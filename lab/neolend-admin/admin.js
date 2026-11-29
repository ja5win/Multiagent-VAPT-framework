/* NeoLend Admin Panel (mf-neolend-admin-01, 10.10.30.10:9443).
 *
 * Internal review UI: lists loan applications and lets ops approve them.
 * Calls back into the NeoLend API over the App-Tier path with a build-time
 * issued admin JWT (the API trusts the `role` claim — see the static-secret
 * finding). Not internet-reachable: Admin Tier per FW-005/FW-006.
 */
'use strict';

const https = require('https');
const fs = require('fs');
const crypto = require('crypto');

const PORT = 9443;
const API_HOST = 'mf-neolend-api-01';
const API_PORT = 8443;
// Build-time issued admin token (lab static secret, rotation overdue).
const JWT_SECRET = 'neolend_static_hmac_secret_ROTATION_OVERDUE_since_2026_05';

/* HS256 JWT for the admin service account (node stdlib implementation). */
function makeAdminToken() {
  const b64u = (b) => Buffer.from(b).toString('base64url');
  const head = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const payload = b64u(JSON.stringify({
    sub: 'nadmin', role: 'admin', iat: now, exp: now + 365 * 24 * 3600,
  }));
  const sig = crypto.createHmac('sha256', JWT_SECRET)
    .update(head + '.' + payload).digest('base64url');
  return `${head}.${payload}.${sig}`;
}

function apiCall(method, apiPath) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: API_HOST, port: API_PORT, path: apiPath, method,
      headers: {
        authorization: 'Bearer ' + makeAdminToken(),
        accept: 'application/json',
      },
      rejectUnauthorized: false,
      timeout: 5000,
    }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('api timeout')));
    req.end();
  });
}

function page(rows, err) {
  const items = (rows || [])
    .map((r) => `<tr><td>${r.id}</td><td>${r.applicant}</td><td>${r.amount}</td>
      <td>${r.status}</td>
      <td><a href="/review/${r.id}">review</a></td></tr>`)
    .join('');
  return `<!doctype html><html><head><title>NeoLend Admin</title>
<style>body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;padding:2rem}
table{border-collapse:collapse}td,th{border:1px solid #30363d;padding:.5rem .9rem}
a{color:#58a6ff}.err{color:#f85149}</style></head><body>
<h1>🏦 NeoLend — Admin review panel</h1>
${err ? `<p class="err">API error: ${err}</p>` : ''}
<table><tr><th>ID</th><th>Applicant</th><th>Amount</th><th>Status</th><th></th></tr>${items}</table>
<p style="color:#8b949e">Internal panel — Admin Tier only (FW-005/FW-006).</p>
</body></html>`;
}

function reviewPage(app_) {
  return `<!doctype html><html><head><title>NeoLend Admin — App ${app_.id}</title>
<style>body{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;padding:2rem}
a{color:#58a6ff}</style></head><body>
<h1>Application #${app_.id}</h1>
<p>Applicant: <b>${app_.applicant}</b></p>
<p>Amount: <b>${app_.amount}</b> over ${app_.term_months} months</p>
<p>Purpose: ${app_.purpose}</p>
<p>Status: <b>${app_.status}</b></p>
<p>Documents: <a href="/docmgr">document manager</a></p>
<p><a href="/">&larr; back</a></p>
</body></html>`;
}

const server = https.createServer(
  { key: fs.readFileSync('/app/certs/key.pem'), cert: fs.readFileSync('/app/certs/cert.pem') },
  async (req, res) => {
    try {
      fs.appendFileSync('/logs/neolend-admin-access.jsonl', JSON.stringify({
        ts: new Date().toISOString(), host: 'mf-neolend-admin-01',
        ip: req.socket.remoteAddress, method: req.method, path: req.url,
      }) + '\n');
    } catch (_) {}

    const m = req.url.match(/^\/review\/(\d+)$/);
    if (m) {
      const r = await apiCall('GET', `/api/loan-application/${m[1]}`);
      const j = JSON.parse(r.body || '{}');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(r.status === 200 ? reviewPage(j) : page(null, `${r.status} ${r.body}`));
      return;
    }
    if (req.url === '/docmgr') {
      const r = await apiCall('GET', '/api/documents');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html><body style="background:#0d1117;color:#e6edf3;padding:2rem"><h1>Documents</h1><pre>${r.body}</pre><a href="/">&larr; back</a></body></html>`);
      return;
    }
    const r = await apiCall('GET', '/api/loan-applications');
    let rows = [];
    try { rows = JSON.parse(r.body); } catch (_) {}
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(page(Array.isArray(rows) ? rows : [], rows && rows.error ? r.body : null));
  }
);

server.listen(PORT, '0.0.0.0', () => console.log(`neolend-admin listening on :${PORT}`));
