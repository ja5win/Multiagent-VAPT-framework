/* Midfields VAPT pipeline — UI logic.
   Talks only to the FastAPI API; SSE for live stage runs. */
"use strict";

const STAGES = ["RECON", "SCANNING", "PRIORITIZE", "EXPLOIT", "REPORT"];
const API = { base: "" };
let state = null;        // pipeline state object
let selected = 1;        // selected stage number
let running = false;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>]/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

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
  populateSessionList(state.session_id);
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

function populateSessionList(sel) {
  jfetch("/api/sessions").then((rows) => {
    const el = $("s-list");
    el.innerHTML = rows.map(s =>
      `<option value="${s.session_id}">${s.session_id} · ${s.target}</option>`).join("");
    if (sel) el.value = sel;
  });
}

async function loadSession(sid) {
  state = await jfetch(`/api/sessions/${sid}`);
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
      <h3>${st.name}</h3>
      <div class="status ${stCls}">${stCls.replace("_", " ")}</div>
      <div class="dim" style="font-size:11px;margin-top:4px">
        ${run.summary ? esc(run.summary).slice(0, 90) : "—"} </div>
    </div>`;
  }).join("");
  strip.querySelectorAll(".stage-card").forEach(card =>
    card.onclick = () => { selected = +card.dataset.n; render(); clearPanels(); });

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
  $("toolres").innerHTML = renderTools(run);
  $("findings").innerHTML = renderFindings(run, st);
  const done = state.stages[4];
  if (st.n === 5 && st.status === "approved" && run && run.summary) {
    // report links come from the stage5 artifact paths
    const sid = state.session_id;
    $("findings").innerHTML += `<div>
      <a class="rep" href="/api/sessions/${sid}/files/report_${sid}.md">report .md</a> ·
      <a class="rep" href="/api/sessions/${sid}/files/report_${sid}.pdf">report .pdf</a>
    </div>`;
  }
}

function renderTools(run) {
  const tools = (run && run.tools) || [];
  if (!tools.length) return `<span class="dim">no tool results yet</span>`;
  return tools.map(t => {
    const cls = { ok: "fnd", skipped: "res", error: "err" }[t.status] || "log";
    return `<div class="f-row ${cls}">[${esc(t.name)}] ${esc(t.status)} — ${esc(t.summary)}</div>`;
  }).join("");
}

function renderFindings(run, st) {
  const fs = (run && run.findings) || [];
  if (!fs.length) return `<span class="dim">no findings emitted</span>`;
  return fs.map(f => {
    const sev = f.severity || f.level || "";
    return `<div class="f-row ${sev && sev.toLowerCase().startsWith("sev") ? sev : ""}">
      <span class="f-sev dim">${esc(f.tool || st.name)}</span>
      ${esc(f.title || f.detail || f.type)} ${f.cve ? "· " + esc(f.cve) : ""}
      ${f.cvss_score != null ? "· " + esc(f.cvss_score) : ""}
      ${f.confirmed != null ? "· confirmed: " + esc(f.confirmed) : ""}
    </div>`;
  }).join("");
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
  running = true;
  clearPanels();
  termLine("log", `▚ launching stage ${n} (${STAGES[n - 1]}) stream…`);
  try {
    const resp = await fetch(`/api/sessions/${state.session_id}/stage/${n}/run`);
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
    await loadSession(state.session_id);
  }
}

function handleEvent(ev, d, n) {
  if (ev === "tool_call") {
    termLine("tool", `▶ ${d.driver}: ${d.tool} ${JSON.stringify(d.args || {}).slice(0, 120)}`);
  } else if (ev === "tool_result") {
    termLine(d.status === "error" ? "err" : "res",
      `■ ${d.tool} [${d.status}] ${d.summary || ""}`);
    if (d.status !== "error") $("toolres").innerHTML +=
      `<div class="f-row fnd">[${esc(d.tool)}] ${esc(d.summary)}</div>`;
    (d.findings || []).forEach(f =>
      $("findings").innerHTML += `<div class="f-row">${esc(JSON.stringify(f)).slice(0, 220)}</div>`);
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
      selected += 1;
      clearPanels();
      render();
      runStage(selected);        // directly proceed to run next stage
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

  populateSessionList();
  const sess = await jfetch("/api/sessions").catch(() => []);
  if (sess.length) { await loadSession(sess[sess.length - 1].session_id); }
  else render();
}
boot();
