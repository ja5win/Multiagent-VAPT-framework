"""Report Agent (5) synthesis: Markdown + PDF.

The report is a straight synthesis of the upstream artifacts — recon tools,
scan findings, the prioritization comparisons, verification/exploitation evidence and
the operator's own review notes — plus the remediation/compliance text served
from the shared RAG. No security tooling runs here. PDF via reportlab."""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from org_rag_phase1.config import LLM_BASE_URL, LLM_MODEL


def render_markdown(state_obj, kb_hits: dict[str, list[dict[str, Any]]],
                    narrative: str = "") -> Path:
    data = state_obj.data
    stages = {st["n"]: st for st in data["stages"]}
    lines: list[str] = []
    ap = lambda s: html.escape(str(s or ""))          # noqa: E731

    mode = data.get("mode", "midfield")
    company = data.get("company") or "Midfield Capital"
    evaluation = mode == "evaluation"
    lines.append("# HackTheBox Evaluation Report" if evaluation
                 else f"# {company} VAPT Engagement Report")
    lines.append(f"*Session `{data['session_id']}` · generated "
                 f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}*")
    lines.append("")
    lines.append("## Engagement parameters")
    lines.append(f"- **Target:** {ap(data['target'])}")
    if data.get("machine_name"):
        lines.append(f"- **Machine:** {ap(data['machine_name'])}")
    if data.get("domain"):
        lines.append(f"- **Domain:** {ap(data['domain'])}")
    if data.get("vhost"):
        lines.append(f"- **Virtual host:** {ap(data['vhost'])}")
    lines.append(f"- **Mode:** `{ap(mode)}`")
    lines.append(f"- **Operator (human-in-the-loop):** {ap(data.get('operator', 'vapt-op'))}")
    if evaluation:
        lines.append("- **Context:** evaluation mode — no organizational "
                     "documents, topology, policy or compliance context. "
                     "Prioritization is a context-blind CVSS/EPSS baseline.")
    else:
        lines.append("- **Context:** organization documents were indexed into "
                     "this session's knowledge base; citations are shown per "
                     "run below.")
    lines.append("- **Model pipeline:** drivers are recorded per run below "
                 "(LLM or honest fallback).")
    if data.get("exploit_consent"):
        lines.append("- **Stage 4 authorization:** explicit proof-only "
                     "exploitation consent recorded"
                     + (f" at `{ap(data.get('exploit_consent_utc'))}`"
                        if data.get("exploit_consent_utc") else "")
                     + ".")
    else:
        lines.append("- **Stage 4 authorization:** verification only — no "
                     "exploitation consent was recorded.")
    lines.append("")

    lines.append("## 1 · Recon")
    rec = _stage_summary(state_obj, 1, "stage1_recon.json")
    lines.append(_stage_lines(rec, "Open ports observed", "tools"))

    lines.append("## 2 · Vulnerability scanning")
    scan = _stage_summary(state_obj, 2, "stage2_scan.json")
    lines.append(_stage_lines(scan, "Findings", "tools"))
    lines.append("")

    lines.append("## 3 · Prioritization (evaluation baseline)"
                 if evaluation else "## 3 · Prioritization (context-aware)")
    if evaluation:
        lines.append("_Context-blind evaluation run: no organizational retrieval, "
                     "citations, dead-end reasoning or compliance weighting._")
        lines.append("")
    pri = _stage_summary(state_obj, 3, "stage3_prioritize.json")
    if pri:
        lines.append(_findings_rank_table(pri))
    else:
        lines.append("_prioritize stage not run._")
    lines.append("")

    lines.append("## 4 · Exploitation evidence (authorized, proof-only)"
                 if data.get("exploit_consent") else
                 "## 4 · Validation evidence (verification only)")
    exp = _stage_summary(state_obj, 4, "stage4_exploit.json")
    lines.append(_stage_lines(exp, "Confirmed / proved findings", "tools"))
    hits = _confirmed_finding_rows(exp)
    observed = _observed_finding_rows(state_obj, hits)
    if observed:
        lines.append("### Observed findings (not Stage-4 confirmed)")
        lines.append("_Detected during discovery or verification and shown for "
                     "operator review; these are not promoted to Stage-4 "
                     "confirmation._")
        lines.append("")
        lines.append("| Source | Finding | Location | Evidence |")
        lines.append("|---|---|---|---|")
        for row in observed:
            lines.append(
                f"| {ap(row.get('source', 'scan'))} "
                f"| {ap(row.get('title') or row.get('type', 'finding'))} "
                f"| {ap(row.get('location', ''))} "
                f"| {ap(str(row.get('evidence', ''))[:240])} |")
        lines.append("")

    if str(narrative or "").strip():
        lines.append("## Model-authored analysis")
        lines.append("_Generated by the stage-5 model from persisted evidence and "
                     "retrieved organizational context; verified evidence is "
                     "listed below._")
        lines.append("")
        lines.extend(str(narrative).strip().splitlines()[:120])
        lines.append("")

    lines.append("## 5 · Findings, remediation and compliance mapping")
    kb = kb_hits or {}
    for h in hits:
        lines.append(_finding_section(h, kb))
    if not hits:
        lines.append("_No confirmed findings recorded — validating scan output directly._")
    lines.append("")

    lines.append("## Compliance retrieval base")
    if kb:
        for kind, rows in sorted(kb.items()):
            for r in rows[:2]:
                lines.append(f"- *[{ap(kind)}]" f"({ap(r.get('source'))})*: "
                             f"{ap((r.get('text') or '')[:200])}…")
    elif evaluation:
        lines.append("_Evaluation mode: no organizational compliance corpus was "
                     "retrieved._")
    else:
        lines.append("_No compliance retrieval rows were returned._")
    lines.append("")

    lines.append("## Operator review trail (human in the loop)")
    for st in data["stages"]:
        run_note = (st.get("runs") or [{}])[-1].get("summary", "")[:300]
        status = st["status"]
        if st["n"] == 5 and status == "running":
            status = "awaiting_review"
        lines.append(f"### Stage {st['n']} · {st['name']} — `{status}`")
        if run_note:
            lines.append(f"> {ap(run_note)}")
        if st.get("notes"):
            lines.append(f"**Operator notes:** {ap(st['notes'])}")
        lines.append("")

    if evaluation and str(data.get("writeup") or "").strip():
        lines.append("## Evaluation writeup reference")
        lines.append("_Operator-supplied HTB writeup excerpt for manual "
                     "side-by-side comparison._")
        lines.append("")
        lines.append(str(data["writeup"])[:6000])
        lines.append("")

    lines.append("## Limitations & honesty statement")
    lines.append("- Tools not installed were **skipped**, never simulated — "
                 "as listed per stage above.")
    if data.get("exploit_consent"):
        lines.append("- Stage 4 ran **proof-only exploitation** after explicit "
                     "operator consent in the disposable Midfield lab: bounded "
                     "SQLi admin-session proof, foreign-record IDOR reads, an "
                     "SSRF admin read, forged-JWT role acceptance against a "
                     "nonexistent record, and at most one stored-XSS canary. "
                     "No database dump, OS shell, persistence, destructive write, "
                     "admin approval/override, or exploit chain was performed.")
    else:
        lines.append("- Stage 4 was **verification-only**: no proof exploitation "
                     "was authorized or attempted. Validation used msf check, "
                     "sqlmap --batch --level=1 --risk=1, GET path confirmation "
                     "and bounded python probes; no exploit chain or shell was "
                     "performed.")
    lines.append("- Model-unreachable stages ran the documented deterministic "
                 "tool plan and are labelled `fallback-deterministic`.")
    if evaluation:
        lines.append("- Evaluation mode intentionally used no organizational "
                     "documents; context-aware claims do not apply to this run.")

    path = Path(state_obj.dir) / f"report_{data['session_id']}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _stage_summary(state_obj, n: int, artifact_name: str) -> dict[str, Any]:
    st = state_obj.stage(n)
    runs = st.get("runs") or []
    return runs[-1] if runs else {}


def _stage_lines(run: dict[str, Any], label: str, key: str) -> str:
    if not run:
        return "_stage not run._\n"
    out = [f"**Run ({run.get('finished_utc', '')[:16]}):** {run.get('summary', '')}"]
    tools = run.get("tools") or []
    if not tools:
        art = _load_artifact(run)
        tools = (art or {}).get("tools") or []
    for t in tools:
        status = t.get("status", "?").upper()
        skip = " — `_skipped: not installed_`" if status == "SKIPPED" else ""
        out.append(f"- `{t.get('name')}` [{status}]{skip} — {t.get('summary', '')[:160]}")
    out.append("")
    return "\n".join(out)


def _findings_rank_table(pri_run: dict[str, Any]) -> str:
    rows = []
    art = pri_run.get("artifact") and _load_artifact(pri_run)
    context_rows = (art or {}).get("aware_ranking") \
        or (art or {}).get("context_rows") or []
    if not context_rows:
        return "_no ranked findings stored._"
    lines = ["| Rank | Finding | Priority | Context risk | CVSS | SLA | Dead end? | Citations |",
             "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(context_rows, 1):
        lines.append(
            f"| {i} | {html.escape(str(r.get('title', ''))[:60])} "
            f"| {r.get('adjusted_priority', '?')} "
            f"| {r.get('context_risk', '?')} | {r.get('cvss_score', '?')} "
            f"| {r.get('sla_days', '?')}d "
            f"| {'yes' if r.get('dead_end') else 'no'} "
            f"| {', '.join(r.get('citations') or ['-'])} |")
    return "\n".join(lines)


def _load_artifact(run: dict[str, Any]) -> dict[str, Any] | None:
    path = run.get("artifact")
    if not path:
        return None
    p = Path(path)
    if not p.is_absolute():                     # artifact names are relative
        return None
    try:
        import json
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def _confirmed_finding_rows(exp_run: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for f in exp_run.get("findings") or []:
        if f.get("type") == "confirmed_vuln":
            f = dict(f)
            f.setdefault("source", f.get("source", "exploit"))
            rows.append(f)
    return rows


_OBSERVED_TYPES = {
    "missing_header", "cookie_issue", "tls_issue", "web_form", "auth_form",
    "web_path", "web_endpoint", "web_403", "vuln", "tls_grade",
}


def _observed_finding_rows(state_obj, confirmed: list[dict[str, Any]],
                           limit: int = 40) -> list[dict[str, Any]]:
    """Latest-run observations that are useful evidence but were not confirmed."""
    seen: set[tuple[str, ...]] = set()
    confirmed_keys = {
        (str(f.get("title") or ""), str(f.get("path") or ""),
         str(f.get("host") or ""), str(f.get("port") or ""))
        for f in confirmed
    }
    rows: list[dict[str, Any]] = []
    for stage_n in (1, 2, 4):
        try:
            runs = state_obj.stage(stage_n).get("runs") or []
        except Exception:
            continue
        for run in runs[-1:]:
            for finding in run.get("findings") or []:
                ftype = str(finding.get("type") or "")
                if ftype not in _OBSERVED_TYPES:
                    continue
                title = str(finding.get("title") or finding.get("issue")
                            or finding.get("header")
                            or finding.get("cookie_name") or ftype)
                key = (ftype, title, str(finding.get("host") or ""),
                       str(finding.get("port") or ""),
                       str(finding.get("path") or ""),
                       str(finding.get("evidence") or "")[:80])
                location = ":".join(str(finding.get(k) or "") for k in
                                    ("host", "port") if finding.get(k))
                if finding.get("path"):
                    location += str(finding.get("path"))
                confirmed_key = (title, str(finding.get("path") or ""),
                                 str(finding.get("host") or ""),
                                 str(finding.get("port") or ""))
                if key in seen or confirmed_key in confirmed_keys:
                    continue
                seen.add(key)
                rows.append({
                    "source": finding.get("source") or f"stage{stage_n}",
                    "type": ftype,
                    "title": title,
                    "location": location,
                    "evidence": finding.get("evidence", ""),
                })
                if len(rows) >= limit:
                    return rows
    return rows


_SECTIONS = {
    "auth_bypass_probe": ("Authentication bypass",
                          ["Parameterized SQL (prepared statements) or ORM for "
                           "login; strip raw string interpolation.",
                           "Rate-limit + lockout policy on the login endpoint.",
                           "Regression test with tautology payloads in CI."]),
    "sqli_probe": ("SQL injection",
                   ["Parameterized SQL (prepared statements) or ORM across all "
                    "queries; unit tests against quote payloads.",
                    "Least-privilege DB account for the application.",
                    "Centralized error pages: no driver errors to the client."]),
    "tls_issue": ("Transport-layer security",
                  ["Deploy a certificate from an internal CA with automated "
                   "renewal; HSTS max-age at the proxy.",
                   "Disable legacy TLS versions (1.0/1.1)."]),
    "missing_header": ("HTTP security headers",
                       ["Set CSP, X-Frame-Options, X-Content-Type-Options, "
                        "Referrer-Policy at the fronting middleware once."]),
    "web_path": ("Exposed paths",
                 ["Git/backup/debug paths must be unreachable; protective "
                  "control at the reverse proxy layer."]),
    "web_path_check": ("Exposed sensitive path",
                       ["Remove .env, backup, config and credential files from "
                        "the web root; store secrets in a managed vault.",
                        "Rotate any credentials or tokens present in exposed "
                        "repository/config files.",
                        "Block .git, .env and backup paths at the reverse proxy "
                        "and add a 404 regression check."]),
}


def _finding_section(h: dict[str, Any], kb: dict[str, list[dict[str, Any]]]) -> str:
    source = str(h.get("source", ""))
    match = max((k for k in _SECTIONS if k in source), key=len, default=None)
    base = (_SECTIONS[match] if match else
            ("Finding", ["Fix per vendor guidance and internal policy."]))
    evidence = str(h.get("evidence", ""))[:300]
    compliance_src = (kb.get("compliance") or [{}])[0].get("source", "policy docs")
    status = h.get("exploit_status")
    status_line = (f"- **Exploitation status:** `{html.escape(str(status))}`"
                   + (f" — {html.escape(str(h.get('impact')))}"
                      if h.get("impact") else "") + "\n") if status else ""
    return (
        f"### {html.escape(str(h.get('title') or base[0]))} — {html.escape(source)}\n"
        f"- **Evidence:** {html.escape(evidence)}\n"
        + status_line +
        f"- **Remediation:**\n" +
        "".join("  1. **" + html.escape(step) + "**\n"
                for step in base[1]) +
        (f"- **Compliance:** obligations and mapping are cited from "
         f"`{html.escape(str(compliance_src))}` (shared org RAG)\n" if kb else "")
    )


# --------------------------------------------------------------------------
# PDF


def write_pdf(md_path: str, pdf_path: str) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9.5,
                          leading=13)
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=20,
                        textColor=colors.HexColor("#111827"))
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=14,
                        textColor=colors.HexColor("#9c1c1c"))
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=11.5)

    md = Path(md_path).read_text(encoding="utf-8")
    flow = []
    for raw in md.splitlines():
        line = raw.rstrip()
        if not line:
            flow.append(Spacer(1, 4))
            continue
        if line.startswith("### "):
            flow.append(Paragraph(_inline(line[4:]), h3))
        elif line.startswith("## "):
            flow.append(Paragraph(_inline(line[3:]), h2))
        elif line.startswith("# "):
            flow.append(Paragraph(_inline(line[2:]), h1))
        elif line.startswith("- "):
            flow.append(Paragraph("• " + _inline(line[2:]), body))
        elif line.startswith("| "):
            flow.append(Paragraph(_inline(line.replace("|", " · ")), body))
        else:
            flow.append(Paragraph(_inline(line), body))

    title = md.splitlines()[0].lstrip("# ").strip() if md.splitlines() else ""
    doc = SimpleDocTemplate(pdf_path, pagesize=letter,
                            title=title or "VAPT Engagement Report")
    doc.build(flow)


def _inline(text: str) -> str:
    t = html.escape(text)
    parts = t.split("**")
    if len(parts) % 2 == 0:
        return t
    out = parts[0]
    for i, part in enumerate(parts[1:], 1):
        out += ("<b>" if i % 2 else "</b>") + part
    return out
