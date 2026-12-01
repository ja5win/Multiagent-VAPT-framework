"""Offline regression tests for workflow/detection logic.

These cover the SQLi baseline comparison, auth-bypass control request,
dead-end port/origin matching, discovery-stage contracts, fallback plans,
CVSS fallback, and the ambiguous msf/sqlmap handling.
"""

from __future__ import annotations

import http.server
import json
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import pytest

from org_rag_phase1.src.tools import exploit_tools, scan_tools
from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.tools.exploit_tools import (
    _SQLMAP_FORCED,
    auth_bypass_probe,
    msf_check,
    sqlmap_check,
    sqli_probe,
)
from org_rag_phase1.src.tools.scan_tools import sslyze_audit
from org_rag_phase1.src.agents.context_agent import OrgContextAgent
from vapt_app import agents as agents_mod
from vapt_app.plans import recon_plan, scan_plan
from vapt_app.priority import _cvss_of, dedupe_findings, enrich_findings


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        return


def _send(handler: http.server.BaseHTTPRequestHandler, status: int,
          body: str, location: str = "") -> None:
    data = body.encode()
    handler.send_response(status)
    if location:
        handler.send_header("Location", location)
    handler.send_header("Content-Type", "text/plain; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


def _sqli_handler(always_error: bool):
    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            fields = parse_qs(self.rfile.read(length).decode())
            value = fields.get("q", [""])[0]
            if always_error or "'" in value:
                _send(self, 200, "You have an error in your SQL syntax near ...")
            else:
                _send(self, 200, "ok")
    return Handler


def _auth_handler(control: tuple[int, str, str],
                  probe: tuple[int, str, str]):
    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            fields = parse_qs(self.rfile.read(length).decode())
            user = fields.get("user", [""])[0]
            status, location, body = probe if "' OR '1'='1'--" in user else control
            _send(self, status, body, location)
    return Handler


@contextmanager
def _serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)


def _ctx() -> ToolContext:
    return ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                       timeout=10)


# --------------------------------------------------------------------------
# EXPLOIT detection logic


def test_sqli_requires_new_signature_over_baseline() -> None:
    with _serve(_sqli_handler(always_error=False)) as server:
        result = sqli_probe(_ctx(), port=server.server_port, path="/search",
                            params={"q": "hello"}, use_post=True)
    assert len(result.findings) == 1
    assert result.findings[0]["param"] == "q"
    assert len(result.meta["captures"]) == 2


def test_sqli_does_not_flag_signature_already_in_baseline() -> None:
    with _serve(_sqli_handler(always_error=True)) as server:
        result = sqli_probe(_ctx(), port=server.server_port, path="/search",
                            params={"q": "hello"}, use_post=True)
    assert result.findings == []
    assert len(result.meta["captures"]) == 2


def test_auth_bypass_confirms_only_against_rejected_control() -> None:
    handler = _auth_handler(
        control=(302, "/login?error=invalid", "invalid credentials"),
        probe=(302, "/dashboard", "dashboard"),
    )
    with _serve(handler) as server:
        result = auth_bypass_probe(_ctx(), port=server.server_port,
                                   path="/login")
    assert len(result.findings) == 1
    assert result.findings[0]["source"] == "auth_bypass_probe"
    assert len(result.meta["captures"]) == 2


@pytest.mark.parametrize("location", ["/", "/error", "/captcha", "/mfa"])
def test_auth_bypass_rejects_non_authenticated_redirects(location: str) -> None:
    handler = _auth_handler(
        control=(302, "/login?error=invalid", "invalid credentials"),
        probe=(302, location, ""),
    )
    with _serve(handler) as server:
        result = auth_bypass_probe(_ctx(), port=server.server_port,
                                   path="/login")
    assert result.findings == []


def test_auth_bypass_requires_control_rejection() -> None:
    handler = _auth_handler(
        control=(302, "/dashboard", "dashboard"),
        probe=(302, "/dashboard", "dashboard"),
    )
    with _serve(handler) as server:
        result = auth_bypass_probe(_ctx(), port=server.server_port,
                                   path="/login")
    assert result.findings == []
    assert "not rejected" in result.summary


def test_auth_bypass_accepts_authenticated_body_marker() -> None:
    handler = _auth_handler(
        control=(200, "", '<form><input type="password" name="password"></form>'),
        probe=(200, "", "Welcome to your dashboard"),
    )
    with _serve(handler) as server:
        result = auth_bypass_probe(_ctx(), port=server.server_port,
                                   path="/login")
    assert len(result.findings) == 1


# --------------------------------------------------------------------------
# dead-end classifier


def _dead_end(target: str, port: int, origin: str, text: str) -> bool:
    agent = OrgContextAgent(use_llm=False)
    finding = {"target": target, "port": port, "assumed_origin": origin}
    dead, _ = agent.analyze_reachability(finding, [{"chunk_text": text}])
    return dead


def test_dead_end_requires_the_finding_port_or_all_traffic() -> None:
    text = "10.10.30.20:9443 is blocked from the DMZ by rule FW-999."
    assert _dead_end("10.10.30.20", 9443, "DMZ", text) is True
    assert _dead_end("10.10.30.20", 443, "DMZ", text) is False


def test_dead_end_accepts_explicit_all_traffic_deny() -> None:
    text = ("10.10.30.20 is blocked from the DMZ by rule FW-006 for all "
            "DMZ-originated traffic.")
    assert _dead_end("10.10.30.20", 443, "Internet via DMZ proxy", text) is True
    assert _dead_end("10.10.30.20", 443, "App Tier", text) is False


def test_dead_end_does_not_treat_allowed_origin_as_denied() -> None:
    text = ("traffic from internal segments toward 10.10.10.5 is denied; only "
            "the DMZ load balancer may pass traffic to it.")
    assert _dead_end("10.10.10.5", 443, "Internal segment", text) is True
    assert _dead_end("10.10.10.5", 443, "DMZ", text) is False


def test_dead_end_handles_but_not_from_clause() -> None:
    text = ("MID-WIKI01 (10.10.20.10) is reachable from all internal segments, "
            "but not from the DMZ or the internet; external traffic is blocked.")
    assert _dead_end("10.10.20.10", 443, "Internet via DMZ proxy", text) is True
    assert _dead_end("10.10.20.10", 443, "Internal segment", text) is False


def test_dead_end_without_topology_is_reachable() -> None:
    agent = OrgContextAgent(use_llm=False)
    finding = {"target": "10.10.10.5", "port": 8080,
               "assumed_origin": "Internal segment"}
    dead, _ = agent.analyze_reachability(finding, [])
    assert dead is False


# --------------------------------------------------------------------------
# stage contracts and fallback plans


class _FakeRunner:
    strict = False

    def __init__(self) -> None:
        self.kwargs: dict[str, Any] = {}

    def drive(self, *args: Any, **kwargs: Any):
        self.kwargs = kwargs
        return "summary", [], "test"


class _ReconState:
    data = {"target": "10.10.10.10", "candidate_ports": [443],
            "scope_hosts": []}

    def finish_run(self, *args: Any, **kwargs: Any) -> None:
        return


class _ScanState(_ReconState):
    def stage(self, number: int) -> dict[str, Any]:
        return {"runs": [{"findings": [{"type": "open_port", "port": 443}]}]}


def _result(name: str, status: str = "ok") -> ToolResult:
    return ToolResult(name=name, command=name, status=status,
                      started_utc="", duration_s=0.0, summary=name)


def test_recon_stage_requires_a_real_scanner() -> None:
    runner = _FakeRunner()
    agents_mod._stage_recon(_ReconState(), runner, lambda *args: None)
    requirements = runner.kwargs.get("requirements") or []
    assert requirements
    predicate = next(p for desc, p in requirements
                     if "discovery scanner" in desc)
    assert predicate([_result("dns_probe")]) is False
    assert predicate([_result("nmap_scan")]) is True


def test_scanning_stage_requires_a_real_scanner() -> None:
    runner = _FakeRunner()
    agents_mod._stage_scanning(_ScanState(), runner, lambda *args: None)
    requirements = runner.kwargs.get("requirements") or []
    predicate = next(p for desc, p in requirements
                     if "discovery scanner" in desc)
    assert predicate([_result("nvd_enrich")]) is False
    assert predicate([_result("web_audit")]) is True


def test_scan_task_does_not_invent_unconfirmed_ports() -> None:
    task = agents_mod.scan_task({"target": "10.10.20.30:8080"}, [])
    assert "observed open ports: none" in task
    assert "reachability verification" in task
    assert "80, 8080" not in task
    assert "10.10.20.30:8080" in task


def test_fallback_plans_are_canonical() -> None:
    recon = recon_plan("10.10.10.10", [80, 443], "example.test")
    assert [name for name, _ in recon] == [
        "dns_probe", "masscan_sweep", "nmap_scan", "http_probe",
        "amass_enum", "osint_harvest",
    ]
    scan = scan_plan("10.10.10.10", [80, 443])
    assert scan[0] == ("web_audit", {"port": 443, "scheme": "https"})
    assert "sslyze_audit" in [name for name, _ in scan]


# --------------------------------------------------------------------------
# scoring and minor exploit-tool fixes


def test_cvss_fallback_does_not_invent_a_medium_score() -> None:
    assert _cvss_of({"severity": "INFO"}) == 0.0
    assert _cvss_of({"severity": "not-a-severity"}) == 0.0
    assert _cvss_of({}) == 0.0
    assert _cvss_of({"cvss_hint": 8.6}) == 8.6


def test_msf_ambiguous_output_is_inconclusive(monkeypatch) -> None:
    monkeypatch.setattr(exploit_tools, "_missing_binary",
                        lambda *args: None)

    def fake_run(tool: str, argv: list[str], timeout: float):
        return ToolResult(name="msf_check", command="msf", status="ok",
                          started_utc="", duration_s=0.0, summary="",
                          stdout="The target is vulnerable. "
                                 "The target appears to be safe."), None

    monkeypatch.setattr(exploit_tools, "_run_subprocess", fake_run)
    result = msf_check(_ctx(), "auxiliary/scanner/http/example")
    assert result.findings == []
    assert "ambiguous" in result.summary


def test_sqlmap_uses_the_forced_flag_constant(monkeypatch) -> None:
    monkeypatch.setattr(exploit_tools, "_missing_binary",
                        lambda *args: None)
    captured: dict[str, list[str]] = {}

    def fake_run(tool: str, argv: list[str], timeout: float):
        captured["argv"] = argv
        return ToolResult(name="sqlmap_check", command="sqlmap", status="ok",
                          started_utc="", duration_s=0.0, summary=""), None

    monkeypatch.setattr(exploit_tools, "_run_subprocess", fake_run)
    sqlmap_check(_ctx(), url="http://127.0.0.1:1234/item", param="q")
    assert all(flag in captured["argv"] for flag in _SQLMAP_FORCED)


# --------------------------------------------------------------------------
# stage-3 dedupe/context and stage-4 validation planning


def test_stage3_dedupes_same_env_exposure_across_tools() -> None:
    rows = dedupe_findings([
        {"type": "vuln", "source": "web_audit",
         "title": "environment file exposed", "host": "10.10.20.10",
         "port": 8443, "path": "/.env", "severity": "CRITICAL",
         "cvss_hint": 9.8},
        {"type": "vuln", "source": "nuclei", "title": "laravel-env",
         "host": "10.10.20.10", "port": 8443, "path": "/.env",
         "severity": "HIGH", "cvss_hint": 8.0},
        {"type": "vuln", "source": "nuclei", "title": "generic-env",
         "host": "10.10.20.10", "port": 8443, "path": "/.env",
         "severity": "HIGH", "cvss_hint": 8.0},
        {"type": "web_form", "source": "web_audit", "title": "Web form",
         "host": "10.10.20.10", "port": 8443, "path": "/"},
    ], default_target="10.10.20.10")
    assert len(rows) == 2
    env = next(r for r in rows if r.get("path") == "/.env")
    assert env["sources"] == ["web_audit", "nuclei"]
    assert "laravel-env" in env["aliases"]
    assert env["cvss_hint"] == 9.8
    # Stage 3 passes scan findings through dedupe before rank_comparator,
    # whose prioritize() path dedupes again. The second pass must be idempotent.
    again = dedupe_findings(rows, default_target="10.10.20.10")
    env2 = next(r for r in again if r.get("path") == "/.env")
    assert env2["sources"] == ["web_audit", "nuclei"]
    assert env2["aliases"] == env["aliases"]
    assert env2["also_reported_by"] == ["nuclei"]


def test_dedupe_merges_untrusted_cert_and_nuclei_self_signed() -> None:
    rows = dedupe_findings([
        {"type": "tls_issue", "source": "sslyze",
         "issue": "untrusted_certificate", "host": "10.10.20.10",
         "port": 8443, "severity": "MEDIUM"},
        {"type": "vuln", "source": "nuclei", "title": "self-signed-ssl",
         "host": "10.10.20.10", "port": 8443, "path": "/",
         "severity": "LOW"},
    ], default_target="10.10.20.10")
    assert len(rows) == 1
    assert rows[0]["sources"] == ["sslyze", "nuclei"]
    assert "self-signed-ssl" in rows[0]["aliases"]
    assert rows[0]["severity"] == "MEDIUM"


class _OriginAgent:
    def enrich_finding(self, finding):
        return SimpleNamespace(adjusted_priority="P1", context_risk_score=9.0,
                               remediation_sla_days=30, citations=[],
                               is_dead_end=False, business_impact="test")


def test_stage3_origin_defaults_to_observed_vantage() -> None:
    rows = enrich_findings([{
        "type": "vuln", "title": "environment file exposed",
        "host": "10.10.20.10", "port": 8443, "path": "/.env",
    }], _OriginAgent(), {}, default_target="10.10.20.10")
    assert rows[0]["assumed_origin"] == "observed operator vantage"
    assert "management VLAN" not in rows[0]["assumed_origin"]
    assert "perimeter/WAF path not asserted" in rows[0]["origin_basis"]


class _Stage4State:
    data = {
        "target": "10.10.20.10:8443", "scope_hosts": [],
        "mode": "midfield", "company": "", "kb_collection": None,
        "context_enabled": True,
    }
    stages = {
        1: [{"type": "open_port", "port": 8443}],
        2: [{"type": "vuln", "source": "web_audit",
             "title": "environment file exposed", "path": "/.env",
             "host": "10.10.20.10", "port": 8443}],
        3: [{"title": "environment file exposed", "path": "/.env",
             "host": "10.10.20.10", "port": 8443, "dead_end": False}],
    }

    def stage(self, n: int) -> dict[str, Any]:
        return {"runs": [{"findings": self.stages.get(n, [])}]}

    def finish_run(self, *args: Any, **kwargs: Any) -> None:
        return None


class _PlanRunner:
    strict = False

    def drive(self, *args: Any, **kwargs: Any):
        self.args = args
        self.kwargs = kwargs
        return "summary", [], "test"


def test_stage4_plan_includes_discovered_env_and_is_validation_only() -> None:
    runner = _PlanRunner()
    agents_mod._stage_exploit(_Stage4State(), runner, lambda *args: None)
    plan = runner.args[3]
    first = dict(plan)["web_path_check"]
    assert "/.env" in first["paths"]
    assert "xss_probe" not in [name for name, _ in plan]
    assert "proof_exploit" not in [name for name, _ in plan]
    task = runner.args[1]
    assert "Real exploitation is NOT authorized" in task
    assert "redacts secrets" in task


class _AuthorizedStage4State(_Stage4State):
    data = {**_Stage4State.data, "exploit_consent": True}


def test_stage4_plan_adds_proof_tools_only_with_consent() -> None:
    runner = _PlanRunner()
    agents_mod._stage_exploit(_AuthorizedStage4State(), runner,
                              lambda *args: None)
    names = [name for name, _ in runner.args[3]]
    assert "xss_probe" in names
    assert "proof_exploit" in names
    task = runner.args[1]
    assert "REAL EXPLOITATION IS AUTHORIZED" in task
    assert "proof-only" in task
    assert "Never dump tables" in task


def test_report_evidence_separates_confirmed_from_observed() -> None:
    state = _Stage4State()
    state.stages[4] = [
        {"type": "confirmed_vuln", "source": "web_path_check",
         "title": "Exposed environment file", "path": "/.env"},
        {"type": "web_path", "source": "web_path_check",
         "title": "HTTP 200 at /", "path": "/"},
    ]
    text = agents_mod._report_evidence(state)
    confirmed_part = text.split("Stage 4 non-confirmed observations")[0]
    observed_part = text.split("Stage 4 non-confirmed observations")[1]
    assert "Exposed environment file" in confirmed_part
    assert "HTTP 200 at /" not in confirmed_part
    assert "HTTP 200 at /" in observed_part


def test_sensitive_path_helper_only_returns_known_files() -> None:
    rows = agents_mod._sensitive_paths_from_findings([
        {"path": "/.env"}, {"path": "/backup.zip"}, {"path": "/login"},
        {"path": "/.git/HEAD"},
    ])
    assert rows == ["/.env", "/backup.zip"]


# --------------------------------------------------------------------------
# SSLyze 6 JSON integration


def _sslyze_payload() -> dict[str, Any]:
    return {
        "sslyze_version": "6.3.0",
        "server_scan_results": [{
            "connectivity_status": "COMPLETED",
            "scan_status": "COMPLETED",
            "scan_result": {
                "certificate_info": {"status": "COMPLETED", "result": {
                    "certificate_deployments": [{
                        "received_certificate_chain": [{
                            "subject": {"rfc4514_string": "CN=test.local"},
                            "not_valid_before": "2026-01-01T00:00:00Z",
                            "not_valid_after": "2030-01-01T00:00:00Z",
                        }],
                        "path_validation_results": [
                            {"was_validation_successful": False},
                        ],
                    }],
                }},
                "tls_1_0_cipher_suites": {"status": "COMPLETED", "result": {
                    "accepted_cipher_suites": [{}],
                }},
                "heartbleed": {"status": "COMPLETED", "result": {
                    "is_vulnerable_to_heartbleed": False,
                }},
            },
        }],
    }


def test_sslyze_uses_json_and_accepts_completed_scan_exit(monkeypatch) -> None:
    monkeypatch.setattr(scan_tools, "_missing_binary", lambda *args: None)
    captured: dict[str, list[str]] = {}

    def fake_run(tool: str, argv: list[str], timeout: float):
        captured["argv"] = argv
        path = Path(argv[argv.index("--json_out") + 1])
        path.write_text(json.dumps(_sslyze_payload()), encoding="utf-8")
        return ToolResult(name="sslyze", command=" ".join(argv), status="error",
                          exit_code=1, started_utc="", duration_s=0.0,
                          summary="exit 1", stderr="FAILED - Not compliant"), None

    monkeypatch.setattr(scan_tools, "_run_subprocess", fake_run)
    result = sslyze_audit(_ctx(), port=8443)
    assert "--regular" not in captured["argv"]
    assert result.status == "ok"
    issues = {f.get("issue") for f in result.findings}
    assert {"untrusted_certificate", "legacy_tls_1_0"} <= issues
    assert "0 TLS note" not in result.summary


def test_sslyze_failure_is_not_reported_as_zero_findings(monkeypatch) -> None:
    monkeypatch.setattr(scan_tools, "_missing_binary", lambda *args: None)

    def fake_run(tool: str, argv: list[str], timeout: float):
        return ToolResult(name="sslyze", command=" ".join(argv), status="error",
                          exit_code=2, started_utc="", duration_s=0.0,
                          summary="usage", stderr="unrecognized arguments"), None

    monkeypatch.setattr(scan_tools, "_run_subprocess", fake_run)
    result = sslyze_audit(_ctx(), port=8443)
    assert result.status == "error"
    assert "sslyze failed" in result.summary
    assert result.findings == []
