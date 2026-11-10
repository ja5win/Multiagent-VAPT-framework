"""The five agent stage definitions + the stage orchestrator.

Stage flow, locked to the product spec:
    1 RECON        Amass/Subfinder, Nmap -sV -sC, Masscan, httpx/Wappalyzer
                   fingerprinting, theHarvester/Shodan OSINT, DNSx
    2 SCANNING     Nuclei, Nikto, testssl/sslyze, NVD API CVE enrichment
    3 PRIORITIZE   No scanning: RAG retrieval (assets/policy/topology),
                   NetworkX observation graph, EPSS, CVSS baseline comparator
    4 EXPLOIT      Metasploit check-only, sqlmap (non-destructive), ffuf,
                   benign python PoC probes with evidence capture
    5 REPORT       RAG retrieval for remediation/compliance text, Markdown +
                   PDF synthesis of everything upstream agents produced

Each stage is ONE LLM tool-calling loop (StageRunner) plus a deterministic
fallback the run is honestly labelled with. Human approval between stages is
enforced by PipelineState.assert_can_run — this module never bypasses it.
"""

from __future__ import annotations

import json
from typing import Any

import requests

from org_rag_phase1.src.retrieve import format_context_for_prompt, retrieve_org_context
from org_rag_phase1.src.tools.base import ToolContext
from vapt_app.priority import build_observation_graph, prioritize
from vapt_app.report import render_markdown, write_pdf
from vapt_app.runner import StageRunner

SCOPE_RULE = (
    "SCOPE: only hosts the operator entered for this session; they are "
    "RFC1918/lab addresses. The platform refuses any tool call whose target "
    "is outside the session scope — never try to work around it."
)


def _stage_system_prompt(stage: str, tool_names: list[str], extra: str = "") -> str:
    tail = (", ".join(tool_names) if tool_names
            else "(retrieval-only stage — the platform executes its retrieval "
                 "call set automatically)")
    return (
        f"You are AGENT {stage} of a human-in-the-loop VAPT pipeline for the "
        "Midfields pentest engagement. You act through JSON tool calls bound "
        "to your stage ONLY. Choose which tools to call, their arguments and "
        "the ORDER yourself; be purposeful, do not repeat a call that already "
        "answered. Skipped tools (not installed) are normal — acknowledge and "
        "move on, never fabricate their output.\n"
        "When the stage is done, reply in plain text (no tool call): "
        "one paragraph summary — what ran, key findings, and whether the "
        "pipeline can move to the next stage.\n"
        f"Tools bound to this stage: {tail}.\n{SCOPE_RULE}\n{extra}"
    )


def recon_task(state: dict[str, Any], ports: list[int]) -> str:
    domain = (state.get("domain") or "").strip()
    return (
        f"Recon target: {state['target']} (session scope: "
        f"{state['target']}{', '.join(state.get('scope_hosts', []))}). "
        f"Candidate port universe: {ports}.\n"
        + (
            f"Domain OSINT target: {domain} (subfinder/amass/theHarvester/shodan "
            "as installed)." if domain
            else "No domain supplied: do NOT run subdomain/OSINT enumeration "
                 "tools; tcp/dns/http tooling on the target only."
        )
        + " Run a fast sweep first, then targeted service/banner discovery, "
          "then live web fingerprinting (protocols, tech stack, headers, TLS)."
    )


def scan_task(state: dict[str, Any], open_ports: list[int]) -> str:
    return (
        f"Scan target {state['target']}. Recon closed with these live ports: "
        f"{open_ports or [80, 8080]} (trust nothing unconfirmed). Discover "
        "vulnerabilities: template-driven scanning where nuclei is installed, "
        "web misconfiguration scan (nikto), a pure-python web posture audit "
        "(always available), TLS audit on any https port, and NVD enrichment "
        "for every CVE id found. Your summary must list each finding with "
        "CVE id, CVSS, severity and the evidence line."
    )


def exploit_task(state: dict[str, Any], targets: list[dict[str, Any]],
                 endpoints: dict[str, Any]) -> str:
    lines = "\n".join(
        f"- {f.get('title', '?')} (severity {f.get('severity') or '?'}, "
        f"risk {f.get('context_risk') or f.get('cvss') or '?'})"
        for f in targets[:5]
    )
    login = endpoints.get("login", {})
    lookup = endpoints.get("lookup", {})
    return (
        f"Confirm — non-destructively — the prioritized findings on "
        f"{state['target']}:\n{lines}\n"
        f"Known app endpoints from the session: login path {login.get('path', '/login')} "
        f"(fields {list(login.get('params', {}).keys()) or 'auto'}); lookup path "
        f"{lookup.get('path', '/lookup')} (param {list(lookup.get('params', {}).keys()) or 'auto'}). "
        "Use the benign PoC probes and confirmation tools (sqlmap check-mode "
        "flags are forced by the platform, msf check-only). Capture the "
        "request/response evidence the report needs and say plainly whether "
        "each finding was CONFIRMED or NOT CONFIRMED."
    )


def derive_report_paths(state: Any) -> tuple[str, str]:
    sid = state.session_id
    return (str(state.dir / f"report_{sid}.md"), str(state.dir / f"report_{sid}.pdf"))


def _run_findings(state: Any, n: int) -> list[dict[str, Any]]:
    st = state.stage(n)
    runs = st.get("runs") or []
    return runs[-1].get("findings", []) if runs else []


# --------------------------------------------------------------------------
# Stage orchestrator


def run_stage(state_obj, n: int, base_url: str, model: str,
              emit) -> dict[str, Any]:
    """Runs stage n (already gated by the caller), emits SSE events, returns
    the stage artifact dict. Never mutates stage status directly — the
    PipelineState calls in this function do (begin/finish/fail)."""
    st = state_obj.stage(n)
    stage_name = st["name"]
    state_obj.begin_run(n)
    raw = str(state_obj.data["target"])
    ctx = ToolContext(
        target=raw.split("//")[-1].rsplit(":", 1)[0],   # bare host; port is a tool arg
        allow_hosts=tuple(state_obj.data.get("scope_hosts", [])),
        emit=emit,
        timeout=420.0,
    )
    runner = StageRunner(ctx, base_url, model)
    try:
        if stage_name == "RECON":
            result = _stage_recon(state_obj, runner, emit)
        elif stage_name == "SCANNING":
            result = _stage_scanning(state_obj, runner, emit)
        elif stage_name == "PRIORITIZE":
            result = _stage_prioritize(state_obj, emit)
        elif stage_name == "EXPLOIT":
            result = _stage_exploit(state_obj, runner, emit)
        elif stage_name == "REPORT":
            result = _stage_report(state_obj, emit)
        else:
            raise RuntimeError(f"unknown stage {stage_name}")
    except Exception as exc:              # noqa: BLE001 — stage boundary
        state_obj.fail_run(n, str(exc))
        emit("log", {"line": f"stage {n} failed: {exc}"})
        return {"error": str(exc)}
    # stage implementation returned successfully — persist the artifact so the
    # report agent (and the UI) can cite exact runs later.
    art_name = {1: "stage1_recon.json", 2: "stage2_scan.json",
                3: "stage3_prioritize.json", 4: "stage4_exploit.json",
                5: "stage5_report.json"}[n]
    art_path = state_obj.dir / art_name
    art_path.write_text(json.dumps(result, indent=1, default=str),
                        encoding="utf-8")
    st = state_obj.stage(n)
    runs = st.get("runs") or []
    if runs:
        runs[-1]["artifact"] = str(art_path)
        state_obj.save()
    return result


# --------------------------------------------------------------------------
# 1 — RECON


def _stage_recon(state_obj, runner, emit) -> dict[str, Any]:
    data = state_obj.data
    ports = data.get("candidate_ports") or [80, 443, 8080, 8443]
    plan = [
        ("dns_probe", {}),
        ("masscan_sweep", {"rate": 2000}),
        ("nmap_scan", {"extra_flags": "", "ports": ports}),
        ("http_probe", {"ports": ports}),
    ]
    if (data.get("domain") or "").strip():
        domain = data["domain"].strip()
        plan += [
            ("amass_enum", {"domain": domain}),
            ("osint_harvest", {"domain": domain}),
        ]
    summary, results, driver = runner.drive(
        "RECON",
        recon_task(data, ports),
        _stage_system_prompt("RECON", [name for name, _ in plan]),
        plan,
        emit,
    )
    if not summary:
        summary = _fallback_summary("RECON", results, driver=driver)
    open_ports, http_bodies = derive_open_ports(results)
    emit("log", {"line": f"RECON complete ({driver}): open {open_ports}"})
    state_obj.finish_run(
        1, summary,
        _collect_findings(results),
        artifact=f"stage1_recon.json", driver=driver,
    )
    return {"tools": [r.to_dict() for r in results], "driver": driver,
            "summary": summary, "open_ports": open_ports}


def derive_open_ports(results) -> tuple[list[int], dict[int, dict]]:
    ports: set[int] = set()
    bodies: dict[int, dict] = {}
    for r in results:
        for f in r.findings:
            if f.get("type") in ("open_port", "http_service"):
                p = f.get("port")
                if isinstance(p, int):
                    ports.add(p)
                if f.get("type") == "http_service":
                    bodies[p] = f
    return sorted(ports), bodies


def _collect_findings(results) -> list[dict[str, Any]]:
    out = []
    for r in results:
        for f in r.findings:
            row = dict(f)
            row["tool"] = r.name
            out.append(row)
    return out


# --------------------------------------------------------------------------
# 2 — SCANNING


def _stage_scanning(state_obj, runner, emit) -> dict[str, Any]:
    data = state_obj.data
    recon = state_obj.stage(1)
    open_ports = []
    if recon.get("runs"):
        for f in recon["runs"][-1].get("findings", []):
            if f.get("type") in ("open_port", "http_service") and isinstance(f.get("port"), int):
                open_ports.append(f["port"])
    open_ports = sorted(set(open_ports)) or [80, 8080]
    scheme = "https" if 443 in open_ports else "http"
    plan: list[tuple[str, dict]] = [
        ("web_audit", {"port": open_ports[0], "scheme": scheme}),
        ("nuclei_scan", {"severity": "low,medium,high,critical"}),
        ("nikto_scan", {"port": open_ports[0]}),
    ]
    summary, results, driver = runner.drive(
        "SCANNING", scan_task(data, open_ports),
        _stage_system_prompt("SCANNING", [n for n, _ in plan] + ["nvd_enrich"]),
        plan, emit,
    )
    if not summary:
        summary = _fallback_summary("SCANNING", results, driver=driver)
    cves = sorted({f.get("cve") for f in _collect_findings(results)
                   if isinstance(f.get("cve"), str) and f.get("cve", "").startswith("CVE")})
    enrich = None
    if cves:
        from org_rag_phase1.src.tools.scan_tools import nvd_enrich
        enrich = nvd_enrich(cve_ids=cves)
        results.append(enrich)
        emit("tool_result", {"tool": "nvd_enrich", "status": enrich.status,
                             "summary": enrich.summary,
                             "findings": enrich.findings})
    emit("log", {"line": f"SCANNING complete ({driver}): "
                         f"{len(_collect_findings(results))} finding(s)"})
    state_obj.finish_run(2, summary, _collect_findings(results),
                         artifact="stage2_scan.json", driver=driver)
    return {"tools": [r.to_dict() for r in results], "driver": driver,
            "summary": summary, "open_ports": open_ports}


# --------------------------------------------------------------------------
# 3 — PRIORITIZE (retrieval-only)


def _stage_prioritize(state_obj, emit) -> dict[str, Any]:
    data = state_obj.data
    scan_findings = _run_findings(state_obj, 2)
    retrieval: dict[str, list[dict]] = {}
    for kind, query in [
        ("asset", f"role owner business unit and criticality of {data['target']}"),
        ("policy", f"security compliance PCI GDPR requirements for {data['target']}"),
        ("topology", f"firewall rules and network segments for {data['target']}"),
    ]:
        rows = retrieve_org_context(query, top_k=4)
        retrieval[kind] = [
            {"source": r.get("source_file"), "type": r.get("source_type"),
             "text": (r.get("chunk_text") or "")[:400]}
            for r in rows
        ]
        emit("tool_call", {"tool": f"rag_{kind}_retrieval",
                           "args": {"query": query}, "driver": "rag"})
        emit("tool_result", {"tool": f"rag_{kind}_retrieval", "status": "ok",
                             "summary": f"{len(rows)} chunk(s) retrieved",
                             "findings": []})

    recon_host = data["target"]
    observed: dict[str, list[int]] = {recon_host: []}
    for f in _run_findings(state_obj, 1):
        if f.get("type") in ("open_port", "http_service") and isinstance(f.get("port"), int):
            observed[recon_host].append(f["port"])
    graph = build_observation_graph("operator-vantage", observed, {}) if \
        observed[recon_host] else {"nodes": 0, "edges": 0,
                                   "shortest_paths_from_vantage": {}}
    emit("tool_call", {"tool": "topology_graph_bfs", "args": {}, "driver": "networkx"})
    emit("tool_result", {"tool": "topology_graph_bfs", "status": "ok",
                         "summary": f"{graph['nodes']} nodes / {graph['edges']} "
                                    "observed edges from the operator vantage",
                         "findings": []})

    pri = prioritize(scan_findings, target=data["target"])
    if pri.get("epss_unavailable"):
        emit("log", {"line": "EPSS API unreachable offline — exploitation "
                             "probability omitted for this run (documented)"})
    emit("tool_result", {"tool": "rank_comparator", "status": "ok",
                         "summary": (f"blind(CVSS) vs aware(context): "
                                     f"{len(pri['blind_ranking'])} findings "
                                     f"ranked both ways"), "findings": []})

    narrative = _narrative_priority(pri, retrieval, emit)
    emit("log", {"line": "PRIORITIZE complete — ranked findings with citations"})
    state_obj.finish_run(3, narrative, [], artifact="stage3_prioritize.json")
    return {"retrieval": retrieval, "graph": graph, "epss": pri["epss"],
            "blind_ranking": pri["blind_ranking"], "aware_ranking": pri["aware_ranking"],
            "context_rows": pri["context_rows"], "summary": narrative}


def _narrative_priority(pri: dict[str, Any], retrieval: dict,
                        emit) -> str:
    rows = pri["aware_ranking"]
    blind = pri["blind_ranking"]
    actionables = [r for r in rows if not r.get("dead_end")][:5]
    dead = [r for r in rows if r.get("dead_end")]
    lines = [
        "Prioritization (context-aware). Reachable, business-relevant paths first:",
    ]
    for i, r in enumerate(actionables, 1):
        lines.append(f"{i}. [row {r.get('id')}] {r.get('title', '?')} — "
                     f"priority {r.get('adjusted_priority', '?')}, risk "
                     f"{r.get('context_risk', '?')}, SLA {r.get('sla_days', '?')}d "
                     f"cited from {', '.join(r.get('citations', []) or ['(no doc)'])}")
    if dead:
        lines.append(f"Dead ends demoted (document-deny): "
                     f"{', '.join(r.get('title', '?') for r in dead)}")
    lines.append("Blind CVSS-only order would have been: "
                 + ", ".join(str(f.get("title") or f.get("detail"))[:40]
                             for f in blind[:5]) + ".")
    text = "\n".join(lines)
    emit("log", {"line": text[:160] + "…"})
    return text


# --------------------------------------------------------------------------
# 4 — EXPLOIT


def _stage_exploit(state_obj, runner, emit) -> dict[str, Any]:
    data = state_obj.data
    pri = state_obj.stage(3)
    rows = []
    if pri.get("runs"):
        rows = pri["runs"][-1].get("findings", [])
    # Prioritize stage stores its computed rows in the artifact; rebuild the
    # view from stage-2 findings through the same deterministic comparator.
    if not rows:
        pri_data = prioritize(_run_findings(state_obj, 2))
        rows = pri_data["aware_ranking"]
    targets = [r for r in rows if isinstance(r, dict) and not r.get("dead_end")]
    endpoints = data.get("endpoints") or {}
    login_eps = endpoints.get("login") or {}
    login_path = login_eps.get("path", "/login")
    lookup = endpoints.get("lookup") or {}
    port = _primary_port(state_obj)
    login_params = login_eps.get("params") or {}
    user_field = list(login_params.keys())[0] if login_params else "username"
    pass_field = list(login_params.keys())[1] if len(login_params) > 1 else "password"
    plan = [
        ("auth_bypass_probe", {"port": port, "path": login_path,
                               "user_field": user_field, "pass_field": pass_field}),
    ]
    if login_params:
        plan.append(("sqli_probe", {"port": port, "path": login_path,
                                    "params": login_params, "use_post": True}))
    host = data["target"].split("//")[-1].rsplit(":", 1)[0]
    lookup_path = lookup.get("path", "/lookup")
    lookup_params = lookup.get("params") or {"merchant": "test"}
    param = list(lookup_params.keys())[0]
    plan += [
        ("sqli_probe", {"port": port, "path": lookup_path,
                        "params": lookup_params, "use_post": False}),
        ("sqlmap_check", {"url": f"http://{host}:{port}{lookup_path}",
                          "param": param}),
        ("ffuf_fuzz", {"port": port}),
    ]
    summary, results, driver = runner.drive(
        "EXPLOIT", exploit_task(data, targets, endpoints),
        _stage_system_prompt("EXPLOIT", [n for n, _ in plan]), plan, emit)
    if not summary:
        summary = _fallback_summary("EXPLOIT", results, driver=driver)
    confirmed = [f for f in _collect_findings(results)
                 if f.get("type") == "confirmed_vuln"]
    emit("log", {"line": f"EXPLOIT complete ({driver}): {len(confirmed)} confirmed"})
    state_obj.finish_run(4, summary, _collect_findings(results),
                         artifact="stage4_exploit.json", driver=driver)
    return {"tools": [r.to_dict() for r in results], "driver": driver,
            "summary": summary, "confirmed": confirmed}


def _primary_port(state_obj) -> int:
    for f in _run_findings(state_obj, 1):
        if f.get("type") == "http_service" and isinstance(f.get("port"), int):
            return f["port"]
    for f in _run_findings(state_obj, 1):
        if f.get("type") == "open_port" and isinstance(f.get("port"), int):
            return f["port"]
    return 80


# --------------------------------------------------------------------------
# 5 — REPORT


def _stage_report(state_obj, emit) -> dict[str, Any]:
    data = state_obj.data
    kb_hits: dict[str, list[dict]] = {}
    for kind, query in [
        ("remediation", "remediation guidance sql injection login bypass "
                        "transport layer security hardening"),
        ("compliance", "HIPAA PCI GDPR compliance obligations and reporting"),
        ("asset", f"business impact of {data['target']}"),
    ]:
        rows = retrieve_org_context(query, top_k=4)
        kb_hits[kind] = [
            {"source": r.get("source_file"), "text": (r.get("chunk_text") or "")[:400]}
            for r in rows
        ]
        emit("tool_call", {"tool": f"rag_{kind}_retrieval",
                           "args": {"query": query}, "driver": "rag"})
        emit("tool_result", {"tool": f"rag_{kind}_retrieval", "status": "ok",
                             "summary": f"{len(rows)} chunk(s) retrieved",
                             "findings": []})

    md_path_s, pdf_path_s = derive_report_paths(state_obj)
    md_path = render_markdown(state_obj, kb_hits)   # writes the .md, returns Path
    write_pdf(str(md_path), pdf_path_s)
    emit("log", {"line": f"REPORT rendered → {md_path} (+ PDF)"})
    state_obj.finish_run(5, "final report generated from pipeline artifacts "
                            "+ compliance retrieval", [],
                         artifact="stage5_report.json")
    return {"report_md": str(md_path), "report_pdf": pdf_path_s,
            "kb_hits": kb_hits, "summary": "report generated"}


def _fallback_summary(stage: str, results, driver: str = "") -> str:
    ran = [r.name for r in results]
    skipped = [r.name for r in results if r.status == "skipped"]
    findings = sum(len(r.findings) for r in results)
    if driver.startswith("llm:"):
        return (f"{stage} (LLM agent started the run; model call failed "
                f"mid-loop, the deterministic plan completed the stage — "
                f"driver {driver}): ran {', '.join(dict.fromkeys(ran)) or 'nothing'}; "
                f"skipped {', '.join(dict.fromkeys(skipped)) or 'nothing'}; "
                f"{findings} raw finding(s).")
    return (f"{stage} (deterministic fallback, local model unreachable): "
            f"ran {', '.join(dict.fromkeys(ran)) or 'nothing'}; "
            f"skipped {', '.join(dict.fromkeys(skipped)) or 'nothing'}; "
            f"{findings} raw finding(s).")
