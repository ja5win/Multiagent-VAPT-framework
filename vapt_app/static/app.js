/* Context-aware VAPT pipeline — UI logic.
   Talks only to the FastAPI API; SSE for live stage runs. */
"use strict";

const STAGES = ["RECON", "SCANNING", "PRIORITIZE", "EXPLOIT", "REPORT"];
const STAGE_LABELS = {};
const stageLabel = (name) => STAGE_LABELS[name] || name;
const API = { base: "" };
const ACTIVE_KEY = "vapt.activeSession";
const stageKey = (sid) => `vapt.stage.${sid}`;
const hydrated = new Set();
let state = null;        // pipeline state object
let selected = 1;        // selected stage number
let running = false;
let checking = false;
let uploading = false;
let selectedFiles = [];
let analysisTimer = null;

const MODE_DEFAULTS = {
  midfield:   { target: "10.10.10.10:443", scope: "10.10.10.10" },
  company:    { target: "10.10.20.10:8443", scope: "10.10.20.10" },
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function rememberSession(sid) {
  if (!sid) return;
  try { localStorage.setItem(ACTIVE_KEY, sid); } catch (_) { /* private mode */ }
}
function rememberStage(sid, n) {
  if (!sid) return;
  try { localStorage.setItem(stageKey(sid), String(n)); } catch (_) { /* private mode */ }
}
function savedStage(sid) {
  try {
    const n = parseInt(localStorage.getItem(stageKey(sid)) || "1", 10);
    return n >= 1 && n <= STAGES.length ? n : 1;
  } catch (_) { return 1; }
}
function savedSession() {
  try { return localStorage.getItem(ACTIVE_KEY); } catch (_) { return null; }
}

function modeName(mode) {
  return ({ midfield: "Midfield demo",
            company: "Company upload" })[mode] || mode || "unknown";
}
function supportedDoc(name) {
  return /\.(txt|md|pdf|docx)$/i.test(String(name || ""));
}
function fileKey(f) {
  return `${f.name}:${f.size}:${f.lastModified}`;
}
function addFiles(fileList) {
  const seen = new Set(selectedFiles.map(fileKey));
  for (const f of Array.from(fileList || [])) {
    if (!supportedDoc(f.name)) continue;
    const key = fileKey(f);
    if (seen.has(key)) continue;
    seen.add(key);
    selectedFiles.push(f);
  }
  selectedFiles = selectedFiles.slice(0, 80);
  renderDocList();
}
function renderDocList() {
  const el = $("doc-list");
  if (!el) return;
  if (!selectedFiles.length) {
    el.innerHTML = `<span class="dim">No documents selected. Choose the client folder or individual .txt/.md/.pdf/.docx files.</span>`;
    return;
  }
  const total = selectedFiles.reduce((n, f) => n + f.size, 0);
  el.innerHTML = selectedFiles.map((f, i) => `<div class="doc-row">
      <span>${i + 1}. ${esc(f.webkitRelativePath || f.name)}</span>
      <span class="dim">${(f.size / 1024).toFixed(1)} KB</span>
    </div>`).join("") +
    `<div class="doc-row"><b>${selectedFiles.length} file(s)</b><span class="dim">${(total / (1024 * 1024)).toFixed(2)} MB</span></div>`;
}
function syncModeUi(applyDefaults = true) {
  const mode = $("s-mode").value || "midfield";
  $("s-company").style.display = mode === "company" ? "" : "none";
  $("midfield-panel").style.display = mode === "midfield" ? "" : "none";
  $("company-panel").style.display = mode === "company" ? "" : "none";
  $("setup-mode").textContent = `· ${modeName(mode)}`;
  $("setup-note").textContent = state
    ? `session ${state.session_id}` : "configure and create a session";
  const d = MODE_DEFAULTS[mode];
  if (d && applyDefaults) {
    const defaults = Object.values(MODE_DEFAULTS).map(x => x.target);
    if (!$("s-target").value.trim() || defaults.includes($("s-target").value.trim()))
      $("s-target").value = d.target;
    const scopes = Object.values(MODE_DEFAULTS).map(x => x.scope);
    if (!$("s-scope").value.trim() || scopes.includes($("s-scope").value.trim()))
      $("s-scope").value = d.scope;
  }
}
function applyStateToControls() {
  if (!state) return;
  $("s-mode").value = state.mode || "midfield";
  $("s-company").value = state.company || "";
  $("s-target").value = state.target || "";
  $("s-domain").value = state.domain || "";
  $("s-vhost").value = state.vhost || "";
  $("s-scope").value = (state.scope_hosts || []).join(", ");
  syncModeUi(false);
}

// ---------------------------------------------------------------- sessions
async function jfetch(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
  return r.json();
}

async function newSession(keepFiles = false) {
  const mode = $("s-mode").value || "midfield";
  const target = $("s-target").value.trim();
  const scope = $("s-scope").value.split(",").map(s => s.trim()).filter(Boolean);
  const company = $("s-company").value.trim();
  if (mode === "company" && !company) {
    setError("enter the company name before creating a company-upload session");
    return null;
  }
  const body = JSON.stringify({
    target: target,
    domain: $("s-domain").value.trim(),
    vhost: $("s-vhost").value.trim(),
    scope_hosts: scope,
    mode: mode,
    company: company,
  });
  try {
    state = await jfetch("/api/sessions", { method: "POST", headers: { "Content-Type": "application/json" }, body });
  } catch (e) {
    setError(e.message.replace(/^Error: \d+: /, ""));   // e.g. 'target refused: empty host'
    return null;
  }
  clearError();
  if (!keepFiles) { selectedFiles = []; renderDocList(); }
  selected = 1;
  rememberSession(state.session_id);
  rememberStage(state.session_id, selected);
  applyStateToControls();
  await populateSessionList(state.session_id);
  render();
  if (state.mode === "company") {
    refreshSessionKb();
    if ((state.analysis || {}).status === "running") pollAnalysis(state.session_id);
  }
  return state;
}

async function ensureSessionForMode(mode, keepFiles = false) {
  const target = $("s-target").value.trim();
  const company = $("s-company").value.trim();
  if (state && state.mode === mode && state.target === target
      && (mode !== "company" || (state.company || "") === company)) {
    return state;
  }
  $("s-mode").value = mode;
  syncModeUi();
  return await newSession(keepFiles);
}

function setError(msg) {
  const el = $("workspace-error");
  el.textContent = "⚠ " + msg;
  el.style.display = "block";
}
function clearError() {
  const el = $("workspace-error");
  el.style.display = "none"; el.textContent = "";
}

async function populateSessionList(sel) {
  const rows = await jfetch("/api/sessions");
  const el = $("s-list");
  el.innerHTML = rows.map(s => {
    const label = [s.session_id, modeName(s.mode), s.company || "", s.target]
      .filter(Boolean).join(" · ");
    return `<option value="${esc(s.session_id)}">${esc(label)}</option>`;
  }).join("");
  const want = sel || (state && state.session_id) || savedSession();
  if (want) el.value = want;
}

async function loadSession(sid) {
  if (!sid) return;
  try {
    state = await jfetch(`/api/sessions/${sid}`);
  } catch (e) {
    setError(e.message);
    return;
  }
  clearError();
  rememberSession(sid);
  selected = savedStage(sid);
  const pick = $("s-list");
  if (pick) pick.value = sid;
  applyStateToControls();
  render();
  if (state.mode === "company") {
    refreshSessionKb();
    if ((state.analysis || {}).status === "running") pollAnalysis(sid);
  }
}

// ---------------------------------------------------------------- setup
function renderSetup() {
  const mode = $("s-mode").value || "midfield";
  const a = state && state.mode === "company" ? (state.analysis || {}) : {};
  $("upload-analyse").disabled = uploading || a.status === "running";
  $("upload-analyse").textContent = uploading ? "UPLOADING…"
    : a.status === "running" ? "ANALYSING…" : "UPLOAD & ANALYSE DOCUMENTS";
  $("doc-consent").disabled = uploading || a.status === "running";
  $("doc-folder").disabled = uploading || a.status === "running";
  $("doc-files").disabled = uploading || a.status === "running";
  $("doc-clear").disabled = uploading || a.status === "running";
  $("run-stage").disabled = running || uploading
    || (state && state.mode === "company" && !state.kb_ready && selected === 1);
  $("s-mode").disabled = running || uploading;
  $("s-company").disabled = running || uploading;
  if (state) {
    $("brand-company").textContent = state.mode === "company"
      ? (state.company || "COMPANY") : "MIDFIELD CAPITAL";
    if (state.mode === "company" && !state.kb_ready) {
      $("kb-badge").textContent = "kb: awaiting docs";
      $("kb-badge").className = "badge down";
    }
  } else {
    $("brand-company").textContent = "CONTEXT-AWARE";
  }
  $("setup-note").textContent = state
    ? `session ${state.session_id}` : "configure and create a session";
}

function analysisCard(row) {
  const tags = [row.source_type, row.business_unit, row.asset_criticality,
    row.compliance_scope].filter(Boolean).map(x => `<span class="tag">${esc(x)}</span>`).join("");
  return `<div class="analysis-card">
    <b>${esc(row.filename || "document")}</b>
    <div>${tags || `<span class="tag">queued</span>`}</div>
    ${row.summary ? `<div class="dim" style="margin-top:4px">${esc(row.summary)}</div>` : ""}
    <div class="dim" style="margin-top:4px">${esc(row.method || "pending")}
      ${row.confidence != null ? ` · confidence ${esc(row.confidence)}` : ""}</div>
  </div>`;
}

function renderAnalysis() {
  const mode = $("s-mode").value || "midfield";
  const a = state && state.mode === "company" ? (state.analysis || {}) : {};
  const status = $("analysis-status");
  const docsEl = $("analysis-docs");
  const briefEl = $("company-brief");
  if (mode !== "company") {
    status.textContent = "";
    docsEl.innerHTML = "";
    briefEl.textContent = "";
    return;
  }
  if (!state) {
    status.textContent = "Select the client folder, enter a company name, then upload. A new company session will be created automatically.";
    docsEl.innerHTML = "";
    briefEl.textContent = "";
    return;
  }
  const s = a.status || "idle";
  const done = a.completed || 0, total = a.total || 0;
  const progress = a.progress || 0;
  let line = "";
  if (uploading) line = "Uploading documents to the session workspace…";
  else if (s === "idle") line = "No documents analysed yet.";
  else if (s === "ready") line = `Documents uploaded (${total}). Starting GPT-OSS analysis…`;
  else if (s === "running") line = `Analysing document ${done}/${total} with GPT-OSS…`;
  else if (s === "done") line = a.summary || `Analysis complete (${total} document(s)).`;
  else if (s === "error") line = `Analysis failed: ${a.error || "unknown error"}`;
  status.innerHTML = `<div>${esc(line)}</div>
    <div class="progress"><span style="width:${Math.max(0, Math.min(100, progress))}%"></span></div>`;
  const docs = (a.documents && a.documents.length) ? a.documents : (state.documents || []);
  docsEl.innerHTML = docs.length
    ? docs.map(analysisCard).join("")
    : `<span class="dim">No documents in this session yet.</span>`;
  briefEl.textContent = a.company_brief || "";
}

async function refreshSessionKb() {
  if (!state || state.mode !== "company") return;
  try {
    const kb = await jfetch(`/api/sessions/${state.session_id}/kb`);
    const n = kb.total_chunks ?? kb.collection_count ?? 0;
    $("kb-badge").textContent = `kb: ${n} chunks`;
    $("kb-badge").className = "badge " + (n ? "ok" : "down");
  } catch (_) {
    $("kb-badge").textContent = "kb: unavailable";
    $("kb-badge").className = "badge down";
  }
}

function pollAnalysis(sid) {
  clearTimeout(analysisTimer);
  const tick = async () => {
    if (!state || state.session_id !== sid) return;
    try {
      const data = await jfetch(`/api/sessions/${sid}/analysis`);
      state.analysis = data.analysis || {};
      state.documents = data.documents || state.documents || [];
      state.kb_ready = !!data.kb_ready;
      renderAnalysis();
      if ((data.analysis || {}).status === "running") {
        analysisTimer = setTimeout(tick, 1500);
      } else {
        refreshSessionKb();
        try { state = await jfetch(`/api/sessions/${sid}`); } catch (_) { /* keep polled view */ }
        render();
      }
    } catch (_) {
      analysisTimer = setTimeout(tick, 3000);
    }
  };
  tick();
}

async function uploadAndAnalyse() {
  if (uploading) return;
  if (!selectedFiles.length) {
    setError("choose the client folder or at least one .txt/.md/.pdf/.docx file first");
    return;
  }
  if (!$("doc-consent").checked) {
    setError("tick the consent checkbox before sending document excerpts to the LLM");
    return;
  }
  if (!$("s-company").value.trim()) {
    setError("enter the company name before uploading documents");
    return;
  }
  uploading = true;
  clearError();
  renderSetup();
  renderAnalysis();
  try {
    const session = await ensureSessionForMode("company", true);
    if (!session) return;
    const sid = session.session_id;
    const fd = new FormData();
    fd.append("consent", "true");
    for (const f of selectedFiles) fd.append("files", f, f.name);
    $("analysis-status").textContent = "Uploading documents to the session workspace…";
    await jfetch(`/api/sessions/${sid}/documents`, { method: "POST", body: fd });
    state = await jfetch(`/api/sessions/${sid}`);
    selectedFiles = [];
    renderDocList();
    await jfetch(`/api/sessions/${sid}/analyse`, { method: "POST" });
    state = await jfetch(`/api/sessions/${sid}`);
    render();
    pollAnalysis(sid);
  } catch (e) {
    setError(e.message.replace(/^Error: \d+: /, ""));
  } finally {
    uploading = false;
    renderSetup();
    renderAnalysis();
  }
}

// ---------------------------------------------------------------- render
function render() {
  if (!state) return;
  const strip = $("strip");
  strip.innerHTML = state.stages.map(st => {
    const stCls = st.status;
    const run = (st.runs || []).slice(-1)[0] || {};
    return `<div class="stage-card ${st.n === selected ? "sel" : ""}" data-n="${st.n}">
      <div class="num">STAGE ${st.n} / 5</div>
      <h3>${esc(stageLabel(st.name))}</h3>
      <div class="status ${stCls}">${stCls.replace("_", " ")}</div>
      <div class="dim" style="font-size:11px;margin-top:4px">
        ${run.summary ? esc(run.summary).slice(0, 90) : "—"} </div>
    </div>`;
  }).join("");
  strip.querySelectorAll(".stage-card").forEach(card =>
    card.onclick = () => {
      if (running) return;              // keep the live console on its own stage
      selected = +card.dataset.n;
      rememberStage(state.session_id, selected);
      render();
    });

  const st = state.stages[selected - 1];
  $("stage-name").textContent = `∥ ${stageLabel(st.name)}` +
    (st.n === 4
      ? (state.exploit_consent
          ? " · proof-only exploitation authorized"
          : " · verification only (no exploit consent)")
      : "");
  const consentWrap = $("exploit-consent-wrap");
  if (consentWrap) {
    const show = st.n === 4 && state.mode === "midfield";
    consentWrap.style.display = show ? "flex" : "none";
    const cb = $("exploit-consent");
    if (cb) {
      cb.checked = !!state.exploit_consent;
      cb.disabled = running || st.status === "running" || st.status === "approved";
    }
  }
  $("gate-msg").textContent =
    st.status === "approved" ? "stage approved — next stage unblocked"
    : st.status === "awaiting_review" ? "review the results, then approve to unlock the next stage"
    : st.status === "running" ? "stage running…"
    : (selected > 1 && state.stages[selected - 2].status !== "approved")
      ? `blocked: stage ${selected - 1} must be approved first (human gate)`
      : "";
  $("approve").disabled = !(
    ["awaiting_review", "approved"].includes(st.status) && !running);
  $("approve").textContent = st.status === "approved"
    ? "APPROVED ✓ (gate open)" : "APPROVE → NEXT STAGE";
  $("gatenotes").value = st.notes || "";

  const run = (st.runs || []).slice(-1)[0];
  $("summary").textContent = run ? (run.summary || "(no summary recorded)")
    : "run a stage to populate the review panel.";
  const checkPanel = $("check-panel");
  if (checkPanel) {
    const show = st.n <= 4;
    checkPanel.style.display = show ? "" : "none";
    if (show) {
      const check = run && run.check;
      $("check-badge").textContent = checking ? "checking…"
        : check ? check.status.replace(/_/g, " ") : "not run";
      $("check-badge").className = "badge " +
        (checking ? "down" : check && check.status === "pass" ? "ok" : "down");
      $("check-stage").disabled = checking || running || uploading || !run;
      $("check-result").innerHTML = renderCheck(check, checking);
    }
  }
  $("term").innerHTML = renderConsole(run);
  $("toolres").innerHTML = renderTools(run);
  $("findings").innerHTML = renderFindings(run, st);
  if (st.n === 5 && run && run.summary) {
    // report links come from the stage5 artifact paths
    const sid = state.session_id;
    $("findings").innerHTML += `<div class="f-report">
      <a class="rep" href="/api/sessions/${sid}/files/report_${sid}.md">report .md</a> ·
      <a class="rep" href="/api/sessions/${sid}/files/report_${sid}.pdf">report .pdf</a>
    </div>`;
  }
  renderSetup();
  renderAnalysis();
  if (run) hydrateRun(st, run);
}

function renderCheck(check, busy) {
  if (busy) return `<span class="dim">Comparing the persisted run with the lab ground truth and asking GPT-OSS to explain the evidence…</span>`;
  if (!check) return `<span class="dim">Run this stage, then check it against the authoritative Midfield ground truth.</span>`;
  const s = check.summary || {};
  const bits = [
    `<b>${esc((check.status || "?").toUpperCase())}</b>`,
    `${s.matched ?? 0}/${s.required ?? 0} required`,
  ];
  if (s.mismatched) bits.push(`${s.mismatched} mismatched`);
  if (s.optional_missing) bits.push(`${s.optional_missing} optional missing`);
  if (s.skipped_by_consent) bits.push(`${s.skipped_by_consent} consent-gated`);
  if (s.forbidden) bits.push(`${s.forbidden} forbidden`);
  if (s.extras) bits.push(`${s.extras} extra observation(s)`);
  const list = (rows, cls) => rows.map(r =>
    `<div class="check-row ${cls}"><b>${esc(r.id || "?")}</b> ${esc(r.title || "")}`
    + (r.observed && r.observed.path ? ` <span class="dim">${esc(r.observed.path)}</span>` : "")
    + (r.reason ? ` <span class="dim">— ${esc(r.reason)}</span>` : "") + `</div>`).join("");
  return `<div class="check-summary">${bits.join(" · ")}</div>`
    + (check.reason ? `<div class="check-row dim">${esc(check.reason)}</div>` : "")
    + list(check.matched || [], "ok")
    + list(check.mismatched || [], "err")
    + list(check.missing || [], "err")
    + list(check.forbidden || [], "err")
    + (check.gt_version ? `<div class="dim check-meta">GT ${esc(check.gt_version)} · ${esc(check.gt_sha256 || "").slice(0, 12)} · ${esc(check.model || "")} · ${esc(check.prompt_version || "")}</div>` : "")
    + (check.explanation ? `<div class="check-explain">${esc(check.explanation).replace(/\n/g, "<br>")}</div>` : "");
}

async function checkStage() {
  if (!state || running || uploading || checking || selected > 4) return;
  const sid = state.session_id, n = selected;
  checking = true;
  render();
  try {
    const result = await jfetch(`/api/sessions/${sid}/stage/${n}/check`, { method: "POST" });
    const st = state.stages[n - 1];
    const run = st && (st.runs || []).slice(-1)[0];
    if (run) run.check = result;
    clearError();
  } catch (e) {
    setError(e.message.replace(/^Error: \d+: /, ""));
  } finally {
    checking = false;
    render();
  }
}

function compact(value, max = 180) {
  if (value == null) return "";
  let text;
  if (typeof value === "string") text = value;
  else { try { text = JSON.stringify(value); } catch (_) { text = String(value); } }
  return text.length > max ? text.slice(0, max) + "…" : text;
}

function sevClass(sev) {
  const s = String(sev || "").toUpperCase();
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(s) ? "sev-" + s : "";
}

function findingTitle(f) {
  const type = f.type || "";
  if (type === "open_port") return `Open tcp/${f.port ?? "?"}`;
  if (type === "http_service") return f.title || `HTTP service on tcp/${f.port ?? "?"}`;
  if (type === "http_unreachable") return `tcp/${f.port ?? "?"} did not answer HTTP`;
  if (type === "missing_header") return `Missing ${f.header || "security"} header`;
  if (type === "tls_issue") return f.detail || "TLS configuration issue";
  if (type === "tls_grade") return `TLS grade: ${f.grade || f.detail || "see evidence"}`;
  if (type === "dns_record") return `${f.record_type || "DNS"} record${f.value ? ": " + f.value : ""}`;
  if (type === "subdomain") return `Subdomain: ${f.value || "?"}`;
  if (type === "osint_email") return `OSINT email: ${f.value || "?"}`;
  if (type === "auth_form") return f.detail || "Login/password form exposed";
  if (type === "web_form") return f.detail || "HTML form exposed";
  if (type === "web_403") return f.detail || "Path returns HTTP 403 (exists)";
  if (type === "vuln") return f.detail || f.title || "Web vulnerability indicator";
  if (type === "cve_enrichment") return f.cve ? `${f.cve} enrichment` : "CVE enrichment";
  if (type === "confirmed_vuln") return f.title || `Confirmed ${f.module || f.source || "vulnerability"}`;
  return f.title || f.detail || f.issue || type || "observation";
}

function findingMeta(f) {
  const bits = [];
  const where = f.host || f.target;
  if (where) bits.push(where);
  if (f.port != null && f.port !== 0) bits.push(`tcp/${f.port}`);
  if (f.path) bits.push(f.path);
  if (f.param) bits.push(`param ${f.param}`);
  if (Array.isArray(f.parameters) && f.parameters.length)
    bits.push(`params ${f.parameters.join(", ")}`);
  if (f.status_code) bits.push(`HTTP ${f.status_code}`);
  if (f.server) bits.push(f.server);
  if (Array.isArray(f.technologies) && f.technologies.length)
    bits.push(f.technologies.join(", "));
  if (f.source && f.type !== "confirmed_vuln") bits.push(f.source);
  if (f.cve) bits.push(f.cve);
  const cvss = f.cvss_score ?? f.cvss_hint;
  if (cvss != null) bits.push(`CVSS ${cvss}`);
  if (f.context_risk != null) bits.push(`risk ${f.context_risk}`);
  if (f.adjusted_priority) bits.push(String(f.adjusted_priority).split(" - ")[0]);
  if (f.sla_days != null) bits.push(`SLA ${f.sla_days}d`);
  if (f.epss != null) bits.push(`EPSS ${f.epss}`);
  if (f.dead_end) bits.push("dead end");
  return bits.join(" · ");
}

function findingEvidence(f, title) {
  const bits = [];
  const add = (value) => {
    if (value == null) return;
    if (Array.isArray(value)) value = value.join("; ");
    if (typeof value === "object") {
      try { value = JSON.stringify(value); } catch (_) { value = String(value); }
    }
    const text = String(value).trim();
    if (text && text !== title && !bits.includes(text)) bits.push(text);
  };
  add(f.evidence);
  add(f.description);
  add(f.detail);
  add(f.summary);
  add(f.business_impact);
  const cites = (f.citations || []).map(c => typeof c === "string"
    ? c : (c.source_file || c.source || c.title || "")).filter(Boolean);
  if (cites.length) add("sources: " + [...new Set(cites)].slice(0, 3).join(", "));
  if (f.signature && !bits.join(" ").includes(f.signature))
    add(`signature: ${f.signature}`);
  const text = bits.join(" — ");
  return text.length > 320 ? text.slice(0, 320) + "…" : text;
}

function findingHtml(f, i) {
  const sev = f.severity || f.level || "";
  const badge = sev || (f.type === "confirmed_vuln" ? "CONFIRMED" : "");
  const title = findingTitle(f);
  const meta = findingMeta(f);
  const evidence = findingEvidence(f, title);
  return `<div class="f-row">
    <div class="f-head">
      ${badge ? `<span class="f-sev ${sevClass(sev)}">${esc(badge)}</span>` : ""}
      <span class="f-num">${i}.</span>
      <span class="f-title">${esc(title)}</span>
    </div>
    ${meta ? `<div class="f-meta">${esc(meta)}</div>` : ""}
    ${evidence ? `<div class="f-ev">↳ ${esc(evidence)}</div>` : ""}
  </div>`;
}

function toolResultHtml(t, i) {
  const name = t.name || t.tool || "tool";
  const status = t.status || "?";
  const cls = { ok: "fnd", skipped: "res", error: "err", timeout: "err" }[status] || "log";
  const count = t.findings_count ?? (Array.isArray(t.findings) ? t.findings.length : 0);
  const args = t.args && Object.keys(t.args).length
    ? compact(t.args, 220) : (t.command ? String(t.command) : "");
  return `<div class="f-row">
    <div class="f-head">
      <span class="f-num">${i}.</span>
      <span class="${cls}">[${esc(name)}]</span>
      <span class="dim">${esc(status)}</span>
      ${count ? `<span class="f-sev dim">${count} finding${count === 1 ? "" : "s"}</span>` : ""}
    </div>
    <div class="f-meta">${esc(t.summary || "(no summary)")}</div>
    ${args ? `<div class="f-ev">$ ${esc(args)}</div>` : ""}
  </div>`;
}

function renderTools(run) {
  const tools = (run && run.tool_results && run.tool_results.length)
    ? run.tool_results : ((run && run.tools) || []);
  if (!tools.length) return `<span class="dim">no tool results recorded for this run</span>`;
  return tools.map((t, i) => toolResultHtml(t, i + 1)).join("");
}

function renderFindings(run, st) {
  const fs = (run && run.findings) || [];
  if (!fs.length) {
    if (st.n === 5 && run && run.summary) {
      return `<div class="f-row">
        <div class="f-head"><span class="f-num">1.</span>
          <span class="f-title">Final report generated</span></div>
        <div class="f-ev">↳ ${esc(run.summary)}</div>
      </div>`;
    }
    return `<span class="dim">no findings recorded for this run</span>`;
  }
  return fs.map((f, i) => findingHtml(f, i + 1)).join("");
}

function renderConsole(run) {
  if (!run) return `<span class="dim">run a stage to populate the console.</span>`;
  const events = (run.events || []).filter(e => e && e.kind);
  const rows = [];
  if (events.length) {
    const shown = events.slice(-400);
    if (events.length > shown.length)
      rows.push(`<div class="res">… ${events.length - shown.length} earlier event(s) omitted …</div>`);
    shown.forEach(e => {
      const p = e.payload || {};
      if (e.kind === "tool_call") {
        rows.push(`<div class="tool">▶ ${esc(p.driver || "tool")}: ${esc(p.tool || "?")} ${esc(compact(p.args, 160))}</div>`);
      } else if (e.kind === "tool_result") {
        const cls = p.status === "error" ? "err" : "res";
        const n = (p.findings || []).length;
        rows.push(`<div class="${cls}">■ ${esc(p.tool || "?")} [${esc(p.status || "?")}] ${esc(p.summary || "")}${n ? ` (+${n} finding${n === 1 ? "" : "s"})` : ""}</div>`);
      } else if (e.kind === "tool_log") {
        rows.push(`<div class="res">   ↳ ${esc(p.line || "")}</div>`);
      } else if (e.kind === "log") {
        rows.push(`<div class="log">${esc(p.line || "")}</div>`);
      } else if (e.kind === "stage_done" && p.error) {
        rows.push(`<div class="err">✗ stage failed: ${esc(p.error)}</div>`);
      }
    });
  } else {
    const tools = (run.tool_results && run.tool_results.length)
      ? run.tool_results : (run.tools || []);
    if (tools.length) {
      rows.push(`<div class="res">(console rebuilt from saved tool results — this legacy run has no event log)</div>`);
      tools.forEach(t => {
        rows.push(`<div class="tool">▶ ${esc(t.driver || "tool")}: ${esc(t.name || t.tool || "?")} ${esc(compact(t.args, 160))}</div>`);
        rows.push(`<div class="${t.status === "error" ? "err" : "res"}">■ ${esc(t.name || t.tool || "?")} [${esc(t.status || "?")}] ${esc(t.summary || "")}</div>`);
      });
    }
  }
  if (run.summary) rows.push(`<div class="fnd">SUMMARY: ${esc(run.summary)}</div>`);
  if (!rows.length)
    return `<span class="dim">no console history for this run — re-run the stage to capture it.</span>`;
  return rows.join("");
}

function legacyTools(art, n) {
  if (Array.isArray(art.tools)) {
    return art.tools.map(t => ({
      name: t.name, status: t.status, summary: t.summary,
      command: t.command, args: t.args, driver: t.driver || t.provenance,
      findings_count: Array.isArray(t.findings) ? t.findings.length : 0,
    }));
  }
  const out = [];
  if (n === 3 && art.retrieval) {
    for (const [kind, rows] of Object.entries(art.retrieval))
      out.push({ name: `rag_${kind}_retrieval`, status: "ok",
        summary: `${(rows || []).length} chunk(s) retrieved`, driver: "rag" });
  }
  if (art.graph) {
    out.push({ name: "topology_graph_bfs", status: "ok",
      summary: `${art.graph.nodes} nodes / ${art.graph.edges} observed edges`,
      driver: "networkx" });
  }
  if (n === 3 && art.aware_ranking) {
    out.push({ name: "rank_comparator", status: "ok",
      summary: `${art.aware_ranking.length} findings ranked (blind vs aware)`,
      driver: "priority" });
  }
  if (n === 5 && art.kb_hits) {
    for (const [kind, rows] of Object.entries(art.kb_hits))
      out.push({ name: `rag_${kind}_retrieval`, status: "ok",
        summary: `${(rows || []).length} chunk(s) retrieved`, driver: "rag" });
  }
  return out;
}

async function hydrateRun(st, run) {
  if (running || !run || !run.artifact || (run.events || []).length) return;
  if (hydrated.has(run.artifact)) return;
  hydrated.add(run.artifact);
  const sid = state.session_id;
  const name = String(run.artifact).split("/").pop();
  try {
    const art = await jfetch(
      `/api/sessions/${encodeURIComponent(sid)}/files/${encodeURIComponent(name)}`);
    if (running || !state || state.session_id !== sid || selected !== st.n) return;
    if (!(run.tool_results || []).length) run.tool_results = legacyTools(art, st.n);
    if (!(run.findings || []).length) {
      const legacy = art.findings || art.confirmed || art.aware_ranking || [];
      if (Array.isArray(legacy) && legacy.length) run.findings = legacy;
    }
    render();
  } catch (_) { /* artifact unavailable — keep the explicit empty-state text */ }
}

// ---------------------------------------------------------------- console
function termLine(cls, text) {
  const el = $("term");
  const d = document.createElement("div");
  d.className = cls; d.textContent = text;
  el.appendChild(d);
  el.scrollTop = el.scrollHeight;
}
function clearPanels() {
  $("term").innerHTML = "";
  $("summary").textContent = "run a stage to populate the review panel.";
  $("findings").innerHTML = "";
  $("toolres").innerHTML = "";
}

// ---------------------------------------------------------------- run + SSE
async function toggleExploitConsent() {
  if (!state || running) return;
  const checked = !!$("exploit-consent").checked;
  try {
    state = await jfetch(`/api/sessions/${state.session_id}/exploit-consent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ consent: checked, acknowledgement: "proof-only" }),
    });
    render();
  } catch (e) {
    setError(e.message.replace(/^Error: \d+: /, ""));
    render();
  }
}

async function runStage(n) {
  if (!state || running || uploading) return;
  if (state.mode === "company" && !state.kb_ready && n === 1) {
    setError("upload and analyse the company documents before running stage 1");
    return;
  }
  const sid = state.session_id;
  running = true;
  selected = n;
  rememberStage(sid, selected);
  render();
  clearPanels();
  $("gate-msg").textContent = "stage running…";
  $("s-list").disabled = true;
  $("s-create").disabled = true;
  $("run-stage").disabled = true;
  termLine("log", `▚ launching stage ${n} (${stageLabel(STAGES[n - 1])}) stream…`);
  try {
    const resp = await fetch(`/api/sessions/${sid}/stage/${n}/run`);
    if (!resp.ok || !resp.body) throw new Error(`${resp.status}: ${await resp.text()}`);
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf("\n\n")) !== -1) {
        const chunk = buf.slice(0, idx); buf = buf.slice(idx + 2);
        let ev = "message", data = "";
        for (const line of chunk.split("\n")) {
          if (line.startsWith("event: ")) ev = line.slice(7).trim();
          else if (line.startsWith("data: ")) data += line.slice(6);
        }
        if (!data) continue;
        handleEvent(ev, JSON.parse(data), n);
      }
    }
    termLine("log", "▚ stream closed");
  } catch (e) {
    termLine("err", "✗ " + e.message);
  } finally {
    running = false;
    $("s-list").disabled = false;
    $("s-create").disabled = false;
    $("run-stage").disabled = false;
    await loadSession(sid);
  }
}

function handleEvent(ev, d, n) {
  if (ev === "tool_call") {
    termLine("tool", `▶ ${d.driver}: ${d.tool} ${compact(d.args, 160)}`);
  } else if (ev === "tool_result") {
    termLine(d.status === "error" ? "err" : "res",
      `■ ${d.tool} [${d.status}] ${d.summary || ""}`);
    const i = $("toolres").querySelectorAll(".f-row").length + 1;
    $("toolres").insertAdjacentHTML("beforeend", toolResultHtml({
      name: d.tool, status: d.status, summary: d.summary,
      findings_count: (d.findings || []).length,
    }, i));
    (d.findings || []).forEach(f => {
      const i = $("findings").querySelectorAll(".f-row").length + 1;
      $("findings").insertAdjacentHTML("beforeend",
        findingHtml({ ...f, tool: d.tool }, i));
    });
  } else if (ev === "tool_log") {
    termLine("res", `   ↳ ${d.line}`);
  } else if (ev === "log") {
    termLine("log", d.line);
  } else if (ev === "stage_done") {
    if (d.error) termLine("err", "✗ stage failed: " + d.error);
    else termLine("fnd", `■ stage ${d.stage} complete — awaiting review`);
    if (d.result && d.result.summary) {
      $("summary").textContent = d.result.summary;
      termLine("fnd", "SUMMARY: " + d.result.summary);
    }
  }
}

// ---------------------------------------------------------------- gates
async function approveStage() {
  if (uploading || running) return;
  try {
    state = await jfetch(`/api/sessions/${state.session_id}/stage/${selected}/approve`,
      { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ notes: $("gatenotes").value }) });
    render();
    if (selected < 5) {
      const next = selected + 1;
      rememberStage(state.session_id, next);
      runStage(next);            // directly proceed to run next stage
    }
  } catch (e) { $("gate-msg").textContent = e.message; }
}

// ---------------------------------------------------------------- boot
async function boot() {
  $("s-create").onclick = () => newSession();
  $("s-list").onchange = (e) => loadSession(e.target.value);
  $("approve").onclick = approveStage;
  $("run-stage").onclick = () => runStage(selected);
  $("check-stage").onclick = checkStage;
  if ($("exploit-consent")) $("exploit-consent").onchange = toggleExploitConsent;
  $("s-mode").onchange = () => {
    if (running || uploading) return;
    syncModeUi();
    renderSetup();
    renderAnalysis();
  };
  $("doc-folder").onchange = (e) => { addFiles(e.target.files); e.target.value = ""; };
  $("doc-files").onchange = (e) => { addFiles(e.target.files); e.target.value = ""; };
  $("doc-clear").onclick = () => { selectedFiles = []; renderDocList(); };
  $("upload-analyse").onclick = uploadAndAnalyse;
  syncModeUi();
  renderDocList();
  renderSetup();
  renderAnalysis();
  document.addEventListener("keydown", (e) => {
    if (e.key === "r" && !e.repeat && document.activeElement.tagName !== "INPUT"
        && document.activeElement.tagName !== "TEXTAREA" && !running && !uploading)
      runStage(selected);
  });
  const [model, kb] = await Promise.all([
    fetch("/api/model").then(r => r.json()).catch(() => null),
    fetch("/api/kb").then(r => r.json()).catch(() => null),
  ]);
  const mb = $("model-badge"), kbb = $("kb-badge");
  if (model && model.reachable) { mb.textContent = `model: ${model.model}`; mb.className = "badge ok"; }
  else { mb.textContent = "model: offline → fallback-deterministic"; mb.className = "badge down"; }
  const n = kb && kb.total_chunks != null ? kb.total_chunks : (kb && kb.collection_count);
  if (n != null) { kbb.textContent = `kb: ${n} chunks`; kbb.className = "badge ok"; }
  else { kbb.textContent = "kb: unavailable"; kbb.className = "badge down"; }

  await populateSessionList(savedSession());
  const sess = await jfetch("/api/sessions").catch(() => []);
  const preferred = savedSession();
  const pick = sess.find(s => s.session_id === preferred) || sess[0];
  if (pick) await loadSession(pick.session_id);
  else render();
}
boot();
