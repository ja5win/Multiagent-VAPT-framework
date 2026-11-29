/* Midfield Capital VAPT pipeline — UI logic.
   Talks only to the FastAPI API; SSE for live stage runs. */
"use strict";

const STAGES = ["RECON", "SCANNING", "PRIORITIZE", "EXPLOIT", "REPORT"];
const API = { base: "" };
const ACTIVE_KEY = "vapt.activeSession";
const stageKey = (sid) => `vapt.stage.${sid}`;
const hydrated = new Set();
let state = null;        // pipeline state object
let selected = 1;        // selected stage number
let running = false;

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

// ---------------------------------------------------------------- sessions
async function jfetch(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
  return r.json();
}

async function newSession() {
  const target = $("s-target").value.trim();
  const scope = $("s-scope").value.split(",").map(s => s.trim()).filter(Boolean);
  const body = JSON.stringify({
    target: target,
    domain: $("s-domain").value.trim(),
    scope_hosts: scope,
  });
  try {
    state = await jfetch("/api/sessions", { method: "POST", headers: { "Content-Type": "application/json" }, body });
  } catch (e) {
    setError(e.message.replace(/^Error: \d+: /, ""));   // e.g. 'target refused: empty host'
    return;
  }
  clearError();
  selected = 1;
  rememberSession(state.session_id);
  rememberStage(state.session_id, selected);
  await populateSessionList(state.session_id);
  render();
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
  el.innerHTML = rows.map(s =>
    `<option value="${esc(s.session_id)}">${esc(s.session_id)} · ${esc(s.target)}</option>`).join("");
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
  render();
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
      <h3>${esc(st.name)}</h3>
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
  $("stage-name").textContent = `∥ ${st.name}`;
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
  if (run) hydrateRun(st, run);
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
  if (type === "confirmed_vuln") return `Confirmed ${f.module || f.source || "vulnerability"}`;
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
async function runStage(n) {
  if (!state || running) return;
  const sid = state.session_id;
  running = true;
  selected = n;
  rememberStage(sid, selected);
  render();
  clearPanels();
  $("gate-msg").textContent = "stage running…";
  $("s-list").disabled = true;
  $("s-create").disabled = true;
  termLine("log", `▚ launching stage ${n} (${STAGES[n - 1]}) stream…`);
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
  $("s-create").onclick = newSession;
  $("s-list").onchange = (e) => loadSession(e.target.value);
  $("approve").onclick = approveStage;
  document.addEventListener("keydown", (e) => {
    if (e.key === "r" && !e.repeat && document.activeElement.tagName !== "INPUT"
        && document.activeElement.tagName !== "TEXTAREA" && !running) runStage(selected);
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
