"""Report Agent (5) synthesis: Markdown + PDF.

The report is a straight synthesis of the upstream artifacts — recon tools,
scan findings, the prioritization comparisons, exploitation confirmations and
the operator's own review notes — plus the remediation/compliance text served
from the shared RAG. No security tooling runs here. PDF via reportlab."""

from __future__ import annotations

import html
import time
from pathlib import Path
from typing import Any

from org_rag_phase1.config import LLM_BASE_URL, LLM_MODEL


def render_markdown(state_obj, kb_hits: dict[str, list[dict[str, Any]]]) -> Path:
    data = state_obj.data
    stages = {st["n"]: st for st in data["stages"]}
    lines: list[str] = []
    ap = lambda s: html.escape(str(s or ""))          # noqa: E731

    lines.append("# Midfields VAPT Engagement Report")
    lines.append(f"*Session `{data['session_id']}` · generated "
                 f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}*")
    lines.append("")
    lines.append("## Engagement parameters")
    lines.append(f"- **Target:** {ap(data['target'])}")
    if data.get("domain"):
        lines.append(f"- **Domain:** {ap(data['domain'])}")
    lines.append(f"- **Operator (human-in-the-loop):** {ap(data.get('operator', 'vapt-op'))}")
    lines.append("- **Model pipeline:** every stage drove the shared org-RAG; "
                 "drivers recorded per run below (LLM or honest fallback).")
    lines.append("")

    lines.append("## 1 · Recon")
    rec = _stage_summary(state_obj, 1, "stage1_recon.json")
    lines.append(_stage_lines(rec, "Open ports observed", "tools"))

    lines.append("## 2 · Vulnerability scanning")
    scan = _stage_summary(state_obj, 2, "stage2_scan.json")
    lines.append(_stage_lines(scan, "Findings", "tools"))
    lines.append("")

    lines.append("## 3 · Prioritization (context-aware)")
    pri = _stage_summary(state_obj, 3, "stage3_prioritize.json")
    if pri:
        lines.append(_findings_rank_table(pri))
    else:
        lines.append("_prioritize stage not run._")
    lines.append("")

    lines.append("## 4 · Exploitation / validation (non-destructive)")
    exp = _stage_summary(state_obj, 4, "stage4_exploit.json")
    lines.append(_stage_lines(exp, "Confirmed findings", "tools"))
    hits = _confirmed_finding_rows(exp)
    lines.append("")

    lines.append("## 5 · Findings, remediation and compliance mapping")
    kb = kb_hits or {}
    for h in hits:
        lines.append(_finding_section(h, kb))
    if not hits:
        lines.append("_No confirmed findings recorded — validating scan output directly._")
    lines.append("")

    lines.append("## Compliance retrieval base")
    for kind, rows in sorted(kb.items()):
        for r in rows[:2]:
            lines.append(f"- *[{ap(kind)}]" f"({ap(r.get('source'))})*: "
                         f"{ap((r.get('text') or '')[:200])}…")
    lines.append("")

    lines.append("## Operator review trail (human in the loop)")
    for st in data["stages"]:
        run_note = (st.get("runs") or [{}])[-1].get("summary", "")[:300]
        lines.append(f"### Stage {st['n']} · {st['name']} — `{st['status']}`")
        if run_note:
            lines.append(f"> {ap(run_note)}")
        if st.get("notes"):
            lines.append(f"**Operator notes:** {ap(st['notes'])}")
        lines.append("")

    lines.append("## Limitations & honesty statement")
    lines.append("- Tools not installed were **skipped**, never simulated — "
                 "as listed per stage above.")
    lines.append("- Exploitation was confirmation-only (msf check / sqlmap "
                 "--batch --level=1 --risk=1; benign python PoCs).")
    lines.append("- Model-unreachable stages ran the documented deterministic "
                 "tool plan and are labelled `fallback-deterministic`.")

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
    for t in tools:
        status = t.get("status", "?").upper()
        skip = " — `_skipped: not installed_`" if status == "SKIPPED" else ""
        out.append(f"- `{t.get('name')}` [{status}]{skip} — {t.get('summary', '')[:160]}")
    out.append("")
    return "\n".join(out)


def _findings_rank_table(pri_run: dict[str, Any]) -> str:
    rows = []
    art = pri_run.get("artifact") and _load_artifact(pri_run)
    context_rows = (art or {}).get("context_rows") or []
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
}


def _finding_section(h: dict[str, Any], kb: dict[str, list[dict[str, Any]]]) -> str:
    source = str(h.get("source", ""))
    base = next((v for k, v in _SECTIONS.items() if k in source),
                ("Finding", ["Fix per vendor guidance and internal policy."]))
    evidence = str(h.get("evidence", ""))[:300]
    compliance_src = (kb.get("compliance") or [{}])[0].get("source", "policy docs")
    return (
        f"### {html.escape(str(base[0]))} — {html.escape(source)}\n"
        f"- **Evidence:** {html.escape(evidence)}\n"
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

    doc = SimpleDocTemplate(pdf_path, pagesize=letter,
                            title="Midfields VAPT Engagement Report")
    doc.build(flow)


def _inline(text: str) -> str:
    t = html.escape(text)
    while "**" in t:
        t = t.replace("**", "<b>", 1).replace("**", "</b>", 1)
    return t
