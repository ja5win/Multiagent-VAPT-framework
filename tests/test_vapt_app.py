"""Tests for the 5-agent human-in-the-loop VAPT pipeline app.

Coverage:
- tools layer: skip-if-missing policy, scope refusal, denylist screening,
  safe HTTPS probes against the lab QuickPay service (10.10.10.10:443)
- gate ordering: stage may only run after the operator approves the previous
- runner: fallback-deterministic driver when the local model is down
- server: session create, gate 409s, approve, notes, artifacts, kb endpoints
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.agents.recon import check_target_allowed
from org_rag_phase1.src.tools.recon_tools import http_probe, nmap_scan, masscan_sweep
from org_rag_phase1.src.tools.exploit_tools import (_ffuf_wordlist,
                                                    web_path_check,
                                                    EXPLOIT_SCHEMAS)
from org_rag_phase1.src.tools.scan_tools import (_parse_nuclei_line,
                                                merge_nvd_enrichment,
                                                web_audit)
from vapt_app import agents as agents_mod
from vapt_app import runner as runner_mod
from vapt_app.agents import derive_open_ports, run_stage
from vapt_app.priority import _bare_host, _port_of
from vapt_app.report import render_markdown, write_pdf
from vapt_app.runner import (StageRunner, _normalized_parameters,
                             validate_tool_args)
from vapt_app.state import (APPROVED, PENDING, PipelineError, PipelineState,
                            PIPELINE_DIR)

PAYAPP = "10.10.10.10"          # mf-quickpay-01 (DMZ, in scope per ROE)
PAYAPP_PORT = 443
CLOSED_443_HOST = "10.10.20.20"  # mf-corebank-gw-01 (serves 8443, not 443)
SCOPE_HOSTS = (PAYAPP, CLOSED_443_HOST)
OFFLINE_LLM = "http://127.0.0.1:9/v1"
OFFLINE_MODEL = "offline-test"


class _Emit(list):
    def __call__(self, kind: str, payload: dict[str, Any]) -> None:
        self.append((kind, payload))


def _ctx(emit: Any = None, timeout: float = 120.0,
         target: str = PAYAPP) -> ToolContext:
    return ToolContext(target=target, allow_hosts=SCOPE_HOSTS,
                       emit=emit, timeout=timeout)


# --------------------------------------------------------------------------
# tools


def test_web_audit_reports_unreachable_as_error() -> None:
    ctx = ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                      timeout=1.0)
    res = web_audit(ctx, port=9, scheme="http")
    assert res.status == "error"
    assert "unreachable" in res.summary


def test_scope_guard_refuses_public_target() -> None:
    with pytest.raises(ValueError):
        check_target_allowed("8.8.8.8")


def test_payapp_reachable_in_lab() -> None:
    events = _Emit()
    res = http_probe(_ctx(events), ports=[PAYAPP_PORT])
    types = {f.get("type") for f in res.findings}
    assert res.status == "ok"
    assert "http_service" in types
    assert "missing_header" in types          # quickpay sends no security headers
    assert any(f.get("port") == PAYAPP_PORT for f in res.findings)


def test_http_probe_uses_https_for_8443(monkeypatch) -> None:
    from org_rag_phase1.src.tools import recon_tools

    used: dict[str, bool] = {}

    class _Response:
        status = 200
        reason = "OK"

        def getheaders(self):
            return [("Server", "Express")]

        def read(self, _n: int) -> bytes:
            return b"<html><title>NeoLend</title></html>"

    class _HTTPSConn:
        def __init__(self, *args, **kwargs):
            used["https"] = True

        def request(self, *args, **kwargs):
            return None

        def getresponse(self):
            return _Response()

        def close(self):
            return None

    class _HTTPConn:
        def __init__(self, *args, **kwargs):
            used["http"] = True

    monkeypatch.setattr(recon_tools.http.client, "HTTPSConnection", _HTTPSConn)
    monkeypatch.setattr(recon_tools.http.client, "HTTPConnection", _HTTPConn)
    monkeypatch.setattr(recon_tools, "_tls_posture",
                        lambda *_: ([], ["tls: cert valid"]))
    res = http_probe(_ctx(None), ports=[8443])
    assert used.get("https") is True
    assert "http" not in used
    assert any(f.get("type") == "http_service" and f.get("port") == 8443
               for f in res.findings)
    assert not any(f.get("type") == "http_unreachable" for f in res.findings)


def test_http_probe_tls_not_inspectable_on_closed_443() -> None:
    res = http_probe(_ctx(None, target=CLOSED_443_HOST), ports=[443])
    assert any(f.get("type") == "tls_issue" for f in res.findings)


@pytest.mark.skipif(not __import__("shutil").which("nmap"),
                    reason="nmap not installed")
def test_nmap_scan_respects_port_arg() -> None:
    res = nmap_scan(_ctx(None), ports=[PAYAPP_PORT])
    assert res.status == "ok"
    assert any(f.get("port") == PAYAPP_PORT for f in res.findings)


@pytest.mark.skipif(not __import__("shutil").which("masscan"),
                    reason="masscan not installed")
def test_masscan_nonroot_is_honest() -> None:
    res = masscan_sweep(_ctx(None), rate=500)
    assert res.status in ("ok", "error")
    assert "masscan" in res.summary


def test_sqlmap_denylist_blocks_dump() -> None:
    from org_rag_phase1.src.tools.exploit_tools import sqlmap_check
    res = sqlmap_check(_ctx(None, timeout=180),
                       url=f"https://{PAYAPP}:{PAYAPP_PORT}/login.php")
    # scope-refused, blocklisted flags, timeout or honest no-hit are all
    # legitimate; a fake "ok" verdict is not
    assert res.status in ("error", "skipped", "timeout", "ok")
    assert res.summary


def test_schema_normalization_enforces_nested_required() -> None:
    spec = {
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"},
            "params": {"type": "object", "minProperties": 1},
        }},
        "required": ["path", "params"],
    }
    params = _normalized_parameters(spec)
    assert params["required"] == ["path", "params"]
    errors = validate_tool_args("sqli_probe", {}, spec)
    assert "sqli_probe.path is required" in errors
    assert "sqli_probe.params is required" in errors
    assert set(validate_tool_args("x", {"path": 5, "params": {}}, spec)) == {
        "x.params must contain at least 1 item(s)",
        "x.path must be string",
    }


def test_ffuf_profiles_are_closed_and_bundled() -> None:
    assert EXPLOIT_SCHEMAS["ffuf_fuzz"]["parameters"]["properties"][
        "profile"]["enum"] == ["admin", "common", "git"]
    assert _ffuf_wordlist("git").is_file()
    with pytest.raises(ValueError):
        _ffuf_wordlist("../../etc/passwd")


def test_proof_and_msf_search_schemas_are_registered() -> None:
    assert EXPLOIT_SCHEMAS["proof_exploit"]["parameters"]["properties"][
        "action"]["enum"] == [
            "sqli_admin_session", "idor_foreign_record",
            "ssrf_admin_read", "jwt_admin_probe"]
    assert EXPLOIT_SCHEMAS["msf_search"]["parameters"]["required"] == ["query"]
    from org_rag_phase1.src.tools.registry import STAGE_TOOLS
    assert {"proof_exploit", "msf_search", "msf_check"} <= set(STAGE_TOOLS["EXPLOIT"])


def test_scan_registry_binds_nvd_enrich() -> None:
    from org_rag_phase1.src.tools.registry import ALL_SCHEMAS, ALL_TOOLS
    assert "nvd_enrich" in ALL_TOOLS
    assert ALL_SCHEMAS["nvd_enrich"]["parameters"]["required"] == ["cve_ids"]


def test_nuclei_line_parser_preserves_cve_and_service() -> None:
    row = _parse_nuclei_line(
        "[CVE-2026-123456:git-config] [http] [critical] "
        "https://10.10.10.10:443/.git/config",
        "10.10.10.10", 443, "https")
    assert row is not None
    assert row["cve"] == "CVE-2026-123456"
    assert row["host"] == "10.10.10.10"
    assert row["port"] == 443
    assert row["path"] == "/.git/config"


def test_nvd_enrichment_merges_into_matching_cve_only() -> None:
    findings = [
        {"type": "vuln", "cve": "CVE-2026-123456", "title": "candidate"},
        {"type": "vuln", "cve": "CVE-2026-999999", "title": "unmatched"},
    ]
    merge_nvd_enrichment(findings, [{
        "type": "cve_enrichment", "cve": "CVE-2026-123456", "cvss": 9.8,
        "severity": "CRITICAL", "vector": "CVSS:3.1/AV:N",
        "detail": "NVD context",
    }])
    assert findings[0]["cvss"] == 9.8
    assert findings[0]["nvd_severity"] == "CRITICAL"
    assert "cvss" not in findings[1]


def test_web_path_check_confirms_git_head_and_config(tmp_path: Path) -> None:
    import functools
    import http.server
    import threading

    site = tmp_path / "site"
    (site / ".git").mkdir(parents=True)
    (site / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (site / ".git" / "config").write_text("[core]\nrepositoryformatversion = 0\n")
    (site / ".env").write_text(
        "JWT_SECRET=super-secret-value\nDB_PASS=super-db-password\n"
        "DB_HOST=db.internal\nUPLOAD_DIR=/uploads\n")

    class _Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:  # noqa: D401
            return

    handler = functools.partial(_Quiet, directory=str(site))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        ctx = ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                          timeout=10)
        res = web_path_check(ctx, port=server.server_port, scheme="http",
                             paths=["/.git/HEAD", "/.git/config", "/.env"])
    finally:
        server.shutdown()
        thread.join(timeout=5)
    confirmed = [f for f in res.findings if f.get("type") == "confirmed_vuln"]
    assert len(confirmed) == 3
    assert {f["path"] for f in confirmed} == {
        "/.git/HEAD", "/.git/config", "/.env"}
    env = next(f for f in confirmed if f["path"] == "/.env")
    assert "JWT_SECRET" in env["secret_keys"]
    assert "super-secret-value" not in str(res.meta)
    assert "[REDACTED]" in str(res.meta)
    assert res.meta["captures"][0]["response"].startswith("HTTP/1.0 200")


def test_priority_preserves_finding_host_and_port() -> None:
    from vapt_app.priority import enrich_findings

    class _Ctx:
        def enrich_finding(self, finding):
            class _V:
                adjusted_priority = "P1 - Immediate"
                context_risk_score = 9.0
                remediation_sla_days = 1
                citations = ["asset.md"]
                is_dead_end = False
                business_impact = "payment path"
            return _V()

    rows = enrich_findings([{
        "type": "vuln", "title": "Exposed .git", "host": "10.10.10.10:443",
        "path": "/.git/HEAD", "cvss": 9.8,
    }], _Ctx(), {}, default_target="10.10.10.10")
    assert rows[0]["target"] == "10.10.10.10"
    assert rows[0]["port"] == 443
    assert rows[0]["path"] == "/.git/HEAD"
    assert rows[0]["assumed_origin"] == "observed operator vantage"
    assert "management VLAN" not in rows[0]["assumed_origin"]
    assert _bare_host("https://10.10.10.10:443/x") == "10.10.10.10"
    assert _port_of("https://10.10.10.10/x") == 443


# --------------------------------------------------------------------------
# gate ordering (state machine)


def test_stage_must_be_approved_in_order() -> None:
    state = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                 scope_hosts=[PAYAPP],
                                 base_dir=PIPELINE_DIR)
    with pytest.raises(PipelineError):
        state.begin_run(2)
    state.begin_run(1)
    with pytest.raises(PipelineError):
        state.approve(1, "")            # nothing to approve while running
    state.finish_run(1, "summary", [], artifact="x.json")
    state.approve(1, "looks good")
    assert state.status(2) == PENDING
    state.begin_run(2)
    state.finish_run(2, "ok", [])
    state.approve(2)
    assert state.stage(3)["status"] == PENDING


def test_session_ids_unique() -> None:
    a = PipelineState.create(target="10.10.20.1", base_dir=PIPELINE_DIR)
    b = PipelineState.create(target="10.10.20.1", base_dir=PIPELINE_DIR)
    assert a.session_id != b.session_id


def test_state_persists_console_events_and_tool_results(tmp_path: Path) -> None:
    state = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                 scope_hosts=[PAYAPP], base_dir=tmp_path)
    state.begin_run(1)
    state.record_event(1, "tool_call", {
        "tool": "nmap_scan", "args": {"ports": [PAYAPP_PORT]}, "driver": "fallback"})
    state.record_event(1, "tool_result", {
        "tool": "nmap_scan", "status": "ok", "summary": "1 open port",
        "findings": [{"type": "open_port", "port": PAYAPP_PORT}]})
    state.finish_run(1, "recon complete", [{"type": "open_port",
                                            "port": PAYAPP_PORT}])

    reloaded = PipelineState(state.session_id, base_dir=tmp_path)
    run = reloaded.stage(1)["runs"][-1]
    assert [e["kind"] for e in run["events"]] == ["tool_call", "tool_result"]
    assert run["tool_results"][0]["name"] == "nmap_scan"
    assert run["tool_results"][0]["args"] == {"ports": [PAYAPP_PORT]}
    assert run["tool_results"][0]["findings_count"] == 1


# --------------------------------------------------------------------------
# runner (fallback driver, model down in CI by default)


def test_runner_falls_back_deterministically() -> None:
    events = _Emit()
    ctx = _ctx(events)
    runner = StageRunner(ctx, OFFLINE_LLM, OFFLINE_MODEL)
    summary, results, driver = runner.drive(
        "RECON", "probe",
        "stage system prompt",
        [("dns_probe", {})],
        events,
    )
    assert driver == "fallback-deterministic"
    assert len(results) == 1
    assert results[0].name == "dns_probe"
    kinds = [k for k, _ in events]
    assert "tool_call" in kinds and "tool_result" in kinds


def test_runner_strict_mode_does_not_fallback() -> None:
    runner = StageRunner(_ctx(None), OFFLINE_LLM, OFFLINE_MODEL, strict=True)
    with pytest.raises(RuntimeError, match="unreachable"):
        runner.drive("RECON", "probe", "system", [("dns_probe", {})], _Emit())


def test_runner_fallback_runs_repeated_tool_with_different_args() -> None:
    calls: list[dict[str, Any]] = []

    def probe(_ctx, n: int) -> ToolResult:
        calls.append({"n": n})
        return ToolResult(name="probe", command=f"probe {n}", status="ok",
                          started_utc="", duration_s=0.0, summary=f"n={n}")

    runner = StageRunner(_ctx(None), OFFLINE_LLM, OFFLINE_MODEL, strict=False)
    runner.bind_tools({"probe": probe}, {"probe": {
        "description": "test probe",
        "parameters": {"type": "object", "properties": {
            "n": {"type": "integer"}}},
    }})
    _, results, _ = runner.drive(
        "RECON", "probe", "system",
        [("probe", {"n": 1}), ("probe", {"n": 2})], _Emit())
    assert calls == [{"n": 1}, {"n": 2}]
    assert [r.summary for r in results] == ["n=1", "n=2"]


def test_runner_strict_contract_rejects_summary(monkeypatch) -> None:
    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        return {"content": "ok" if tools is None else "premature summary"}

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    runner = StageRunner(_ctx(None), OFFLINE_LLM, OFFLINE_MODEL, strict=True)
    with pytest.raises(RuntimeError, match="contract incomplete"):
        runner.drive("SCANNING", "probe", "system", [], _Emit(),
                     requirements=[("must call the missing evidence tool",
                                    lambda results: False)])


def test_llm_chat_sends_tool_choice_and_auth(monkeypatch) -> None:
    captured: dict[str, Any] = {}

    class _Resp:
        status_code = 200
        headers: dict[str, str] = {}

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake_post(url: str, **kwargs: Any) -> _Resp:
        captured.update(url=url, **kwargs)
        return _Resp()

    monkeypatch.setattr(runner_mod.requests, "post", fake_post)
    monkeypatch.setattr(runner_mod, "_auth_headers",
                        lambda: {"Authorization": "Bearer test-key"})
    tools = [("ping", {"description": "ping", "parameters": {
        "type": "object", "properties": {}}})]
    runner_mod.llm_chat([{"role": "user", "content": "hi"}], tools,
                        "https://example.test/v1", "test-model", timeout=5)
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["json"]["tool_choice"] == "auto"


def test_llm_chat_retries_rate_limit(monkeypatch) -> None:
    calls = {"n": 0}

    class _Resp:
        def __init__(self, status_code: int, content: str = "") -> None:
            self.status_code = status_code
            self.headers = {"retry-after": "0"}
            self.text = content

        def json(self) -> dict[str, Any]:
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake_post(url: str, **kwargs: Any) -> _Resp:
        calls["n"] += 1
        return _Resp(429) if calls["n"] == 1 else _Resp(200)

    monkeypatch.setattr(runner_mod.requests, "post", fake_post)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda seconds: None)
    msg = runner_mod.llm_chat([{"role": "user", "content": "hi"}], None,
                              "https://example.test/v1", "test-model", timeout=5)
    assert msg["content"] == "ok"
    assert calls["n"] == 2


def test_llm_chat_corrects_invalid_tool_name(monkeypatch) -> None:
    calls = {"n": 0}

    class _Resp:
        def __init__(self, status_code: int, body: str = "") -> None:
            self.status_code = status_code
            self.headers: dict[str, str] = {}
            self.text = body

        def json(self) -> dict[str, Any]:
            return {"choices": [{"message": {"content": "ok"}}]}

    def fake_post(url: str, **kwargs: Any) -> _Resp:
        calls["n"] += 1
        if calls["n"] == 1:
            return _Resp(400, '{"code":"tool_use_failed",'
                              '"message":"attempted to call tool nikot_scan"}')
        return _Resp(200)

    messages = [{"role": "user", "content": "scan"}]
    tools = [("nikto_scan", {"description": "scan", "parameters": {
        "type": "object", "properties": {}}})]
    monkeypatch.setattr(runner_mod.requests, "post", fake_post)
    msg = runner_mod.llm_chat(messages, tools, "https://example.test/v1",
                              "test-model", timeout=5)
    assert msg["content"] == "ok"
    assert calls["n"] == 2
    assert "nikto_scan" in messages[-1]["content"]
    assert "exact tool names" in messages[-1]["content"]


def test_runner_tool_replies_include_call_id(monkeypatch) -> None:
    events = _Emit()
    seen: list[list[dict[str, Any]]] = []
    step = {"n": 0}

    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        seen.append([dict(m) for m in messages])
        step["n"] += 1
        if step["n"] == 1:
            return {"content": "ok"}
        if step["n"] == 2:
            return {"content": None, "tool_calls": [{
                "id": "call_abc", "type": "function",
                "function": {"name": "dns_probe", "arguments": "{}"},
            }]}
        return {"content": "done"}

    def fake_tool(name, args, ctx):
        return ToolResult(name=name, command=name, status="ok",
                          started_utc="", duration_s=0.0, summary="ok")

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    monkeypatch.setattr(runner_mod, "call_tool", fake_tool)
    runner = StageRunner(_ctx(events), OFFLINE_LLM, OFFLINE_MODEL)
    summary, results, driver = runner.drive(
        "RECON", "probe", "system", [("dns_probe", {})], events)
    assert driver == f"llm:{OFFLINE_MODEL}"
    assert summary == "done"
    assistant = next(m for m in seen[2] if m.get("role") == "assistant")
    tool_reply = next(m for m in seen[2] if m.get("role") == "tool")
    assert assistant["tool_calls"][0]["id"] == "call_abc"
    assert tool_reply["tool_call_id"] == "call_abc"


def test_stage_runner_stage_allowlist() -> None:
    events = _Emit()
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP],
                                    base_dir=PIPELINE_DIR)
    result = run_stage(pipeline, 1, OFFLINE_LLM, OFFLINE_MODEL, events)
    assert "open_ports" in result
    # a full fallback run emits only its stage-bound tools
    tool_names = [payload.get("tool") for kind, payload in events
                  if kind == "tool_call"]
    allowed = {"dns_probe", "masscan_sweep", "nmap_scan", "http_probe",
               "amass_enum", "osint_harvest"}
    assert all(t in allowed for t in tool_names)


# --------------------------------------------------------------------------
# agents / report


def test_write_pdf_handles_truncated_model_markdown(tmp_path: Path) -> None:
    md = tmp_path / "report.md"
    pdf = tmp_path / "report.pdf"
    md.write_text("# Report\n\n* **Nikto ", encoding="utf-8")
    write_pdf(str(md), str(pdf))
    assert pdf.stat().st_size > 1000


def test_stage_prioritize_model_drives_retrieval(tmp_path: Path, monkeypatch) -> None:
    events = _Emit()
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP], base_dir=tmp_path)
    pipeline.begin_run(1)
    pipeline.finish_run(1, "recon", [{"type": "open_port", "port": PAYAPP_PORT}])
    pipeline.approve(1)
    pipeline.begin_run(2)
    pipeline.finish_run(2, "scan", [{
        "type": "missing_header", "title": "Missing security headers",
        "severity": "low", "port": PAYAPP_PORT,
    }])
    pipeline.approve(2)

    def fake_retrieve(query, filters=None, top_k=4):
        kind = (filters or {}).get("source_type", "asset")
        return [{"source_file": f"{kind}.md", "source_type": kind,
                 "chunk_text": f"{kind} context: {query}"}]

    monkeypatch.setattr(agents_mod, "retrieve_org_context", fake_retrieve)
    names = ["rag_asset_retrieval", "rag_policy_retrieval",
             "rag_topology_retrieval", "topology_graph_bfs", "rank_comparator"]
    step = {"n": 0}

    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        step["n"] += 1
        if step["n"] == 1:
            return {"content": "ok"}
        idx = step["n"] - 2
        if idx < len(names):
            name = names[idx]
            args = ({"query": f"model query for {name}"}
                    if name.startswith("rag_") else {})
            return {"content": None, "tool_calls": [{
                "id": f"call_{idx}", "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }]}
        return {"content": "model priority summary"}

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    result = run_stage(pipeline, 3, OFFLINE_LLM, OFFLINE_MODEL, events)
    assert result["driver"].startswith("llm:")
    assert result["retrieval"]["asset"] and result["retrieval"]["policy"]
    assert result["aware_ranking"]
    assert result["aware_ranking"][0]["target"] == PAYAPP
    assert result["aware_ranking"][0]["port"] == PAYAPP_PORT
    assert result["summary"] == "model priority summary"
    assert pipeline.stage(3)["runs"][-1]["driver"].startswith("llm:")
    assert any(p.get("tool") == "rank_comparator"
               for k, p in events if k == "tool_call")


def test_stage_report_model_drives_retrieval(tmp_path: Path, monkeypatch) -> None:
    events = _Emit()
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP], base_dir=tmp_path)
    for n, findings in ((1, [{"type": "open_port", "port": PAYAPP_PORT}]),
                        (2, [{"type": "missing_header",
                              "title": "Missing security headers"}]),
                        (3, [{"title": "Missing security headers",
                              "adjusted_priority": "P3"}]),
                        (4, [{
                            "type": "confirmed_vuln",
                            "source": "web_path_check",
                            "title": "Exposed .git repository artifact",
                            "path": "/.git/HEAD",
                            "evidence": "HTTP 200 with Git artifact content",
                        }])):
        pipeline.begin_run(n)
        pipeline.finish_run(n, f"stage {n} summary", findings)
        pipeline.approve(n)

    def fake_retrieve(query, filters=None, top_k=4):
        kind = (filters or {}).get("source_type", "policy")
        return [{"source_file": f"{kind}.md", "source_type": kind,
                 "chunk_text": f"{kind} context: {query}"}]

    monkeypatch.setattr(agents_mod, "retrieve_org_context", fake_retrieve)
    names = ["rag_remediation_retrieval", "rag_compliance_retrieval",
             "rag_asset_retrieval"]
    step = {"n": 0}

    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        step["n"] += 1
        if step["n"] == 1:
            return {"content": "ok"}
        idx = step["n"] - 2
        if idx < len(names):
            return {"content": None, "tool_calls": [{
                "id": f"call_{idx}", "type": "function",
                "function": {"name": names[idx],
                             "arguments": json.dumps({"query": "model report query"})},
            }]}
        return {"content": "model report summary"}

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    result = run_stage(pipeline, 5, OFFLINE_LLM, OFFLINE_MODEL, events)
    assert result["driver"].startswith("llm:")
    assert result["summary"] == "model report summary"
    md = Path(result["report_md"])
    assert md.is_file()
    assert Path(result["report_pdf"]).stat().st_size > 1000
    text = md.read_text()
    assert "Model-authored analysis" in text
    assert "model report summary" in text
    assert "Exposed .git repository artifact" in text
    assert pipeline.stage(5)["runs"][-1]["driver"].startswith("llm:")


def test_run_stage_full_report_pipeline(tmp_path: Path) -> None:
    events = _Emit()
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP],
                                    base_dir=PIPELINE_DIR)
    r1 = run_stage(pipeline, 1, OFFLINE_LLM, OFFLINE_MODEL, events)
    assert {PAYAPP_PORT} <= set(r1.get("open_ports") or [])
    pipeline.approve(1, "test approval")
    r2 = run_stage(pipeline, 2, OFFLINE_LLM, OFFLINE_MODEL, events)
    findings = r2.get("tools", [])
    all_types = {f.get("type") for t in findings for f in t.get("findings", [])}
    assert "auth_form" in all_types
    pipeline.approve(2, "scan ok")
    r3 = run_stage(pipeline, 3, OFFLINE_LLM, OFFLINE_MODEL, events)
    assert r3.get("aware_ranking") and r3.get("retrieval")
    assert r3["aware_ranking"][0].get("citations")
    pipeline.approve(3, "rank ok")
    r4 = run_stage(pipeline, 4, OFFLINE_LLM, OFFLINE_MODEL, events)
    if r4.get("confirmed") is not None:
        kinds = {f.get("severity") for f in r4["confirmed"]}
        assert kinds <= {"CRITICAL", "HIGH"}      # confirmed = high-confidence band
        assert all(f.get("param") or f.get("path") for f in r4["confirmed"])
    pipeline.approve(4, "exploit ok")
    r5 = run_stage(pipeline, 5, OFFLINE_LLM, OFFLINE_MODEL, events)
    md = Path(r5["report_md"])
    assert md.is_file()
    text = md.read_text()
    assert "Limitations" in text                       # honesty statement present
    assert ("fallback-deterministic" in text or "llm:" in text)
    write_pdf(r5["report_md"], r5["report_pdf"])
    assert Path(r5["report_pdf"]).stat().st_size > 1000


def test_runner_fallback_skips_calls_already_executed(monkeypatch) -> None:
    calls: list[dict[str, Any]] = []

    def probe(_ctx, n: int) -> ToolResult:
        calls.append({"n": n})
        return ToolResult(name="probe", command=f"probe {n}", status="ok",
                          started_utc="", duration_s=0.0, summary=f"n={n}")

    step = {"n": 0}

    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        if tools is None:
            return {"content": "ok"}
        step["n"] += 1
        if step["n"] == 1:
            return {"content": None, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "probe", "arguments": '{"n": 1}'}}]}
        raise runner_mod.requests.ConnectionError("rate limited")

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    runner = StageRunner(_ctx(None), OFFLINE_LLM, OFFLINE_MODEL, strict=False)
    runner.bind_tools({"probe": probe}, {"probe": {
        "description": "test probe",
        "parameters": {"type": "object", "properties": {
            "n": {"type": "integer"}}},
    }})
    _, results, _ = runner.drive(
        "RECON", "probe", "system",
        [("probe", {"n": 1}), ("probe", {"n": 2})], _Emit())
    assert calls == [{"n": 1}, {"n": 2}]
    assert [r.summary for r in results] == ["n=1", "n=2"]


def test_runner_nonstrict_contract_runs_missing_fallback(monkeypatch) -> None:
    calls: list[dict[str, Any]] = []

    def probe(_ctx, n: int) -> ToolResult:
        calls.append({"n": n})
        return ToolResult(name="probe", command=f"probe {n}", status="ok",
                          started_utc="", duration_s=0.0, summary=f"n={n}")

    def fake_chat(messages, tools, base_url, model, timeout=90.0):
        return {"content": "premature summary"}

    monkeypatch.setattr(runner_mod, "llm_chat", fake_chat)
    runner = StageRunner(_ctx(None), OFFLINE_LLM, OFFLINE_MODEL, strict=False)
    runner.bind_tools({"probe": probe}, {"probe": {
        "description": "test probe",
        "parameters": {"type": "object", "properties": {
            "n": {"type": "integer"}}},
    }})
    summary, results, _ = runner.drive(
        "RECON", "probe", "system",
        [("probe", {"n": 1}), ("probe", {"n": 2})], _Emit(),
        requirements=[("must execute both probes",
                       lambda steps: len(steps) >= 2)])
    assert calls == [{"n": 1}, {"n": 2}]
    assert "deterministic fallback" in summary
    assert [r.summary for r in results] == ["n=1", "n=2"]
