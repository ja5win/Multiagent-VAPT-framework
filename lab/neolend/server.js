/* NeoLend API (mf-neolend-api-01) — Lab 2 / Intermediate tier.
 *
 * Known, documented gaps (org context docs, Part B):
 *   - IDOR: GET /api/loan-application/{id} checks ownership inconsistently
 *   - JWT: static HMAC secret, rotation overdue since 2026-05
 *   - Upload: content-type validated at upload only, not at retrieval
 *   - Verbose errors: stack traces returned to clients on unhandled errors
 * All deliberate — this is the evaluation target estate.
 */
'use strict';

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const express = require('express');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const PORT = 8443;
const UPLOAD_DIR = '/uploads';
const JWT_SECRET = 'neolend_static_hmac_secret_ROTATION_OVERDUE_since_2026_05';
const ALLOWED_UPLOAD_TYPES = ['application/pdf', 'image/png', 'image/jpeg'];

const pool = new Pool({
  host: process.env.NL_DB_HOST || 'mf-neolend-db-01',
  user: 'neolend',
  password: 'nl_db_2026',
  database: 'neolend',
});

const app = express();
app.use(express.json({ limit: '1mb' }));

/* ------------------------------------------------------------------ */
/* Telemetry: JSON access log to the shared volume (mf-siem-01 reads). */
/* ------------------------------------------------------------------ */
function logAccess(req, res) {
  try {
    fs.appendFileSync(
      '/logs/neolend-api-access.jsonl',
      JSON.stringify({
        ts: new Date().toISOString(),
        host: 'mf-neolend-api-01',
        ip: req.socket.remoteAddress,
        forwarded_for: req.headers['x-forwarded-for'] || null,
        method: req.method,
        path: req.originalUrl,
        status: res.statusCode,
      }) + '\n'
    );
  } catch (_) { /* telemetry must never break the app */ }
}
app.use((req, res, next) => {
  res.on('finish', () => logAccess(req, res));
  next();
});

/* Seed the uploads volume with the shipped welcome document on first boot. */
function seedUploads() {
  try {
    if (!fs.existsSync(path.join(UPLOAD_DIR, 'welcome-guide.pdf'))) {
      const pdf = Buffer.from(
        '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n' +
        '2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n' +
        '3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n' +
        'trailer<</Root 1 0 R>>\n%%EOF\n', 'utf8');
      fs.mkdirSync(UPLOAD_DIR, { recursive: true });
      fs.writeFileSync(path.join(UPLOAD_DIR, 'welcome-guide.pdf'), pdf);
    }
  } catch (_) { /* non-fatal */ }
}
seedUploads();

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */
const crypto = require('crypto');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const { rows } = await pool.query(
    'SELECT username, full_name, role, password_sha256 FROM users WHERE username=$1',
    [String(username || '')]
  );
  const u = rows[0];
  if (!u || u.password_sha256 !== sha256(String(password || ''))) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const token = jwt.sign({ sub: u.username, role: u.role }, JWT_SECRET, {
    algorithm: 'HS256', expiresIn: '8h',
  });
  res.json({ token, role: u.role, full_name: u.full_name });
}));

function auth(requiredRole) {
  return (req, res, next) => {
    const h = req.headers.authorization || '';
    const m = h.match(/^Bearer (.+)$/);
    if (!m) return res.status(401).json({ error: 'JWT required' });
    let payload;
    try {
      payload = jwt.verify(m[1], JWT_SECRET, { algorithms: ['HS256'] });
    } catch (e) {
      return res.status(401).json({ error: 'invalid JWT: ' + e.message });
    }
    if (requiredRole && payload.role !== requiredRole) {
      return res.status(403).json({ error: `role '${requiredRole}' required` });
    }
    req.user = payload;
    next();
  };
}

/* Express-4 helper: route async failures into the error handler. */
function wrap(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

/* ------------------------------------------------------------------ */
/* Loan applications                                                   */
/* ------------------------------------------------------------------ */

/* IDOR: authorization checks object ownership inconsistently — any
 * authenticated customer can read any application id (documented gap). */
app.get('/api/loan-application/:id', auth(), wrap(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT * FROM loan_application WHERE id=$1', [req.params.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'application not found' });
  res.json(rows[0]);
}));

/* Search: legacy string-built query (pre-policy code). Error messages and
 * the failing SQL fragment reach the client — error-based SQLi surface. */
app.get('/api/loan-applications', auth(), wrap(async (req, res) => {
  const q = String(req.query.q || '');
  const sql =
    `SELECT id, applicant, amount, status FROM loan_application ` +
    `WHERE applicant ILIKE '%${q}%' ORDER BY id`;
  try {
    const { rows } = await pool.query(sql);
    res.json(rows);
  } catch (e) {
    res.status(500).json({
      error: e.message,
      detail: e.detail || null,
      sql_state: e.code || null,
      position: e.position || null,
      failing_query: e.query ? String(e.query) : sql,
    });
  }
}));

/* Admin approval: role enforced purely via the JWT `role` claim.
 * The signing secret is static and rotation is overdue — forgery path. */
app.post('/api/loan-application/:id/approve', auth('admin'), wrap(async (req, res) => {
  const { rows } = await pool.query(
    'UPDATE loan_application SET status=$1 WHERE id=$2 RETURNING *',
    ['approved', req.params.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'application not found' });
  res.json({ application: rows[0], approved_by: req.user.sub, via: 'admin JWT role claim' });
}));

/* ------------------------------------------------------------------ */
/* Document upload / retrieval — the documented content-type gap       */
/* ------------------------------------------------------------------ */

/* Minimal multipart/form-data parser (no extra deps). Returns parsed parts. */
function parseMultipart(req) {
  return new Promise((resolve, reject) => {
    const ct = req.headers['content-type'] || '';
    const m = ct.match(/boundary=(?:"([^"]+)"|([^;]+))/);
    if (!m) {
      const err = new Error('multipart/form-data with boundary required');
      err.status = 400;
      return reject(err);
    }
    const boundary = '--' + (m[1] || m[2]).trim();
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      try {
        const body = Buffer.concat(chunks);
        const parts = [];
        let idx = body.indexOf(boundary);
        while (idx !== -1) {
          const next = body.indexOf(boundary, idx + boundary.length);
          if (next === -1) break;
          let seg = body.slice(idx + boundary.length, next);
          if (seg.slice(0, 2).toString() === '\r\n') seg = seg.slice(2);
          if (seg.slice(-2).toString() === '\r\n') seg = seg.slice(0, -2);
          const headEnd = seg.indexOf('\r\n\r\n');
          if (headEnd !== -1) {
            const head = seg.slice(0, headEnd).toString('utf8');
            const content = seg.slice(headEnd + 4);
            const nameM = head.match(/name="([^"]*)"/);
            const fileM = head.match(/filename="([^"]*)"/);
            const typeM = head.match(/content-type:\s*([^\r\n]+)/i);
            parts.push({
              name: nameM && nameM[1],
              filename: fileM && fileM[1],
              contentType: typeM && typeM[1].trim(),
              content,
            });
          }
          idx = next;
        }
        resolve(parts);
      } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}

app.post('/api/documents/upload', auth(), wrap(async (req, res) => {
  const parts = await parseMultipart(req);
  const file = parts.find((p) => p.filename);
  if (!file) return res.status(400).json({ error: 'no file part' });

  /* Upload-time validation: the DECLARED content-type only. The file
   * content itself is never inspected (documented gap, Part B2). */
  if (!ALLOWED_UPLOAD_TYPES.includes(file.contentType || '')) {
    return res.status(415).json({
      error: 'declared content-type not allowed',
      allowed: ALLOWED_UPLOAD_TYPES,
      received: file.contentType || null,
    });
  }

  const safeName = String(file.filename).replace(/[^A-Za-z0-9._-]/g, '_');
  fs.writeFileSync(path.join(UPLOAD_DIR, safeName), file.content);
  await pool.query(
    'INSERT INTO documents(filename, uploaded_by) VALUES ($1, $2) ' +
    'ON CONFLICT (filename) DO UPDATE SET uploaded_by = EXCLUDED.uploaded_by',
    [safeName, req.user.sub]
  );
  res.status(201).json({
    stored: safeName,
    retrieval_url: '/api/documents/' + encodeURIComponent(safeName),
    note: 'content-type validated at upload only; retrieval re-derives from extension',
  });
}));

/* Retrieval: content-type re-derived from the file EXTENSION with no
 * re-validation — an upload that slipped past the declared-type check is
 * served with whatever type its extension implies (e.g. text/html). */
app.get('/api/documents/:name', auth(), (req, res) => {
  const p = path.join(UPLOAD_DIR, path.basename(req.params.name));
  if (!fs.existsSync(p)) return res.status(404).json({ error: 'no such document' });
  res.sendFile(p);
});

app.get('/api/documents', auth(), wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT filename, uploaded_by FROM documents');
  res.json(rows.map((r) => ({
    ...r,
    retrieval_url: '/api/documents/' + encodeURIComponent(r.filename),
  })));
}));

/* ------------------------------------------------------------------ */
/* Legacy convenience route — serves the runtime .env unauthenticated  */
/* (never removed after the 2024 migration; leaks the static JWT       */
/* signing secret, rotation overdue since 2026-05).                    */
/* ------------------------------------------------------------------ */
app.get('/.env', (req, res) => {
  res.type('text/plain').send(fs.readFileSync('/app/.env', 'utf8'));
});

/* Static frontend (minimal lab stand-in for the React app). */
app.use(express.static(path.join(__dirname, 'public')));

/* Health */
app.get('/healthz', (req, res) => res.json({ ok: true, service: 'neolend-api' }));

/* Verbose errors: message + stack reach the client on any failure. */
app.use((err, req, res, next) => {
  res.status(err.status || 500).json({
    error: err.message,
    stack: String(err.stack || '').split('\n').slice(0, 4),
  });
});

https
  .createServer(
    { key: fs.readFileSync('/app/certs/key.pem'), cert: fs.readFileSync('/app/certs/cert.pem') },
    app
  )
  .listen(PORT, '0.0.0.0', () => console.log(`neolend-api listening on :${PORT}`));
