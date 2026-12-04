"""Regression tests for the detection gaps in the evaluation report.

Covers the exact SQLi payload, vhost/Host propagation, dot-less git paths,
multi-cookie auditing, TLS version evidence, SPA/API endpoint discovery,
observed-finding reporting, SSRF/XSS/IDOR probes, citation selection and
lab-profile scheduling.
"""

from __future__ import annotations

import base64
import functools
import html
import http.server
import json
import re
import threading
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from org_rag_phase1.src.agents.context_agent import _citations_for_finding
from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.tools import exploit_tools, recon_tools, scan_tools
from org_rag_phase1.src.tools.exploit_tools import (
    auth_bypass_probe,
    idor_probe,
    msf_check,
    msf_search,
    proof_exploit,
    ssrf_probe,
    web_path_check,
    xss_probe,
)
from org_rag_phase1.src.tools.recon_tools import http_probe
from org_rag_phase1.src.tools.scan_tools import web_audit
from vapt_app import agents as agents_mod
from vapt_app.lab_profiles import profile_for
from vapt_app.report import render_markdown


class _Quiet(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        return


def _send(handler: http.server.BaseHTTPRequestHandler, status: int, body: str,
          headers: dict[str, str] | None = None) -> None:
    data = body.encode()
    handler.send_response(status)
    for key, value in (headers or {}).items():
        handler.send_header(key, value)
    handler.send_header("Content-Type", "text/plain; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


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


def _ctx(port: int, vhost: str = "", *, authorized: bool = False) -> ToolContext:
    return ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                       timeout=10, vhost=vhost,
                       mode="midfield" if authorized else "",
                       exploit_authorized=authorized,
                       lab_profile=(profile_for("10.10.10.10", 443, "",
                                                "midfield")
                                    if authorized else {}))


# --------------------------------------------------------------------------
# Bug 1: exact payload / vhost plumbing


def test_auth_bypass_uses_mysql_comment_with_required_space() -> None:
    seen: list[str] = []

    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            fields = parse_qs(self.rfile.read(length).decode())
            user = fields.get("user", [""])[0]
            seen.append(user)
            if user.endswith("-- "):
                _send(self, 302, "dashboard", {"Location": "/dashboard"})
            else:
                _send(self, 401, "invalid credentials")

    with _serve(Handler) as server:
        result = auth_bypass_probe(_ctx(server.server_port),
                                   port=server.server_port, path="/login")
    assert any(value.endswith("-- ") for value in seen)
    assert len(result.findings) == 1


def test_tool_context_vhost_sets_host_and_rejects_header_injection() -> None:
    seen: list[str] = []

    class Handler(_Quiet):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Host", ""))
            _send(self, 200, "<html><title>NeoLend</title></html>")

    with _serve(Handler) as server:
        result = http_probe(_ctx(server.server_port, "neolend.midfield.lab"),
                            ports=[server.server_port])
    assert seen and seen[0] == "neolend.midfield.lab"
    assert result.findings[0]["vhost"] == "neolend.midfield.lab"

    with pytest.raises(ValueError):
        ToolContext(target="127.0.0.1", vhost="evil.example\r\nX-Injected: 1")


def test_web_path_check_and_ffuf_send_vhost(monkeypatch) -> None:
    seen: list[str] = []

    class Handler(_Quiet):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Host", ""))
            _send(self, 404, "nope")

    with _serve(Handler) as server:
        web_path_check(_ctx(server.server_port, "corebank.midfield.lab"),
                       port=server.server_port, scheme="http",
                       paths=["/git/HEAD"])
    assert seen == ["corebank.midfield.lab"]

    monkeypatch.setattr(exploit_tools, "_missing_binary", lambda *args: None)
    captured: dict[str, list[str]] = {}

    def fake_run(tool: str, argv: list[str], timeout: float):
        captured["argv"] = argv
        return (ToolResult(name="ffuf", command=" ", status="ok",
                           started_utc="", duration_s=0.0, summary="",
                           stdout=""), 0.0)

    monkeypatch.setattr(exploit_tools, "_run_subprocess", fake_run)
    exploit_tools.ffuf_fuzz(_ctx(1, "neolend.midfield.lab"), port=443,
                            scheme="https")
    assert "Host: neolend.midfield.lab" in captured["argv"]


# --------------------------------------------------------------------------
# Bug 9 / 10: cookies and TLS versions


def test_http_probe_preserves_all_cookies_and_flags_missing_attributes() -> None:
    class Handler(_Quiet):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.send_header("Set-Cookie",
                             "strict=def; HttpOnly; Secure; SameSite=Lax")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    with _serve(Handler) as server:
        result = http_probe(_ctx(server.server_port), ports=[server.server_port])
    cookie_rows = [f for f in result.findings if f.get("type") == "cookie_issue"]
    assert len(cookie_rows) == 1
    row = cookie_rows[0]
    assert row["cookie_name"] == "session"
    assert {"HttpOnly", "SameSite"} <= set(row["missing"])


def test_tls_version_findings_report_legacy_and_missing_13() -> None:
    findings, notes = recon_tools._tls_version_findings(
        "10.10.10.10", 443,
        {"TLSv1": True, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": False},
    )
    issues = {f["issue"] for f in findings}
    assert {"legacy_tls_1_0", "legacy_tls_1_1", "tls_1_3_not_offered"} <= issues
    assert any("TLSv1.2" in line for line in notes)


# --------------------------------------------------------------------------
# Bug 3 / 4: JS endpoint discovery and dot-less git


def test_web_audit_discovers_js_fetch_login_and_params(tmp_path: Path) -> None:
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text(
        "<html><body><form onsubmit='return doLogin(event)'>"
        "<input id='u'><input id='p' type='password'></form>"
        "<script src='app.js'></script></body></html>", encoding="utf-8")
    (site / "app.js").write_text(
        "fetch('/api/login', {method: 'POST', body: JSON.stringify("
        "{username: u.value, password: p.value})});", encoding="utf-8")

    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(site))
    with _serve(handler) as server:
        result = web_audit(_ctx(server.server_port), port=server.server_port,
                           scheme="http")
    endpoints = [f for f in result.findings if f.get("type") == "web_endpoint"]
    login = next(f for f in endpoints if f.get("path") == "/api/login")
    assert login["method"] == "POST"
    assert {"username", "password"} <= set(login["params"])
    assert any(c.get("label") == "/" for c in result.meta.get("captures") or [])

    class _State:
        def stage(self, n: int) -> dict[str, Any]:
            return {"runs": [{"findings": result.findings}]}

    resolved = agents_mod._endpoints_from_scan(_State())
    assert resolved["login"]["path"] == "/api/login"
    assert resolved["login"]["content_type"] == "json"


def test_web_audit_and_path_check_find_dotless_git(tmp_path: Path) -> None:
    site = tmp_path / "site"
    (site / "git").mkdir(parents=True)
    (site / "git" / "HEAD").write_text("ref: refs/heads/main\n")
    (site / "git" / "config").write_text("[core]\nrepositoryformatversion = 0\n")

    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(site))
    with _serve(handler) as server:
        audit = web_audit(_ctx(server.server_port), port=server.server_port,
                          scheme="http")
        check = web_path_check(_ctx(server.server_port), port=server.server_port,
                               scheme="http", paths=["/git/HEAD", "/git/config"])
    assert any(f.get("path") in ("/git/HEAD", "/git/config")
               and f.get("type") == "vuln" for f in audit.findings)
    assert len([f for f in check.findings
                if f.get("type") == "confirmed_vuln"]) == 2
    assert agents_mod._git_paths_from_findings(
        [{"path": "/git/HEAD"}]) == ["/git/HEAD"]


# --------------------------------------------------------------------------
# Bug 2: observed findings in the rendered report


def _report_state(tmp_path: Path):
    from vapt_app.state import PipelineState
    state = PipelineState.create(target="10.10.10.10:443",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    stage_rows = {
        1: [{"type": "missing_header", "source": "http_probe",
             "header": "Content-Security-Policy",
             "evidence": "CSP not deployed", "host": "10.10.10.10",
             "port": 443}],
        2: [{"type": "cookie_issue", "source": "http_probe",
             "cookie_name": "PHPSESSID", "missing": ["HttpOnly", "Secure"],
             "evidence": "session cookie missing HttpOnly/Secure",
             "host": "10.10.10.10", "port": 443},
            {"type": "cookie_issue", "source": "xss_probe",
             "cookie_name": "PHPSESSID", "missing": ["HttpOnly"],
             "evidence": "stale cookie result from an earlier run",
             "host": "10.10.10.10", "port": 80}],
        3: [],
        4: [{"type": "confirmed_vuln", "source": "web_path_check",
             "title": "Exposed .git repository artifact", "path": "/.git/HEAD",
             "evidence": "HTTP 200 with Git artifact content"},
            {"type": "cookie_issue", "source": "idor_probe",
             "cookie_name": "PHPSESSID", "missing": ["HttpOnly", "SameSite"],
             "evidence": "authenticated session cookie weak flags",
             "host": "10.10.10.10", "port": 443}],
    }
    for n, findings in stage_rows.items():
        state.begin_run(n)
        state.finish_run(n, f"stage {n}", findings)
        state.approve(n)
    state.begin_run(2)
    state.finish_run(2, "stage 2 rerun", [stage_rows[2][0]])
    state.approve(2)
    return state


def test_report_renders_observed_findings_separately(tmp_path: Path) -> None:
    state = _report_state(tmp_path)
    path = render_markdown(state, {})
    text = path.read_text()
    assert "Observed findings (not Stage-4 confirmed)" in text
    assert "CSP not deployed" in text
    assert "session cookie missing HttpOnly/Secure" in text
    assert "authenticated session cookie weak flags" in text
    assert "stale cookie result from an earlier run" not in text
    confirmed = text.split("Observed findings (not Stage-4 confirmed)")[0]
    assert "CSP not deployed" not in confirmed


# --------------------------------------------------------------------------
# Bugs 5 / 7 / 8: SSRF, XSS, IDOR


def _json_login_handler():
    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode()
            if self.path == "/api/login":
                data = json.loads(body or "{}")
                if data.get("username") in ("dave", "alice", "bob"):
                    _send(self, 200, json.dumps({"token": "tok-"
                                                 + data["username"]}),
                          {"Content-Type": "application/json"})
                else:
                    _send(self, 401, '{"error":"invalid credentials"}')
                return
            if self.path == "/transfer.php":
                fields = parse_qs(body)
                note = fields.get("note", [""])[0]
                Handler.note = note
                _send(self, 302, "", {"Location": "/receipt.php?tx=1"})
                return
            _send(self, 404, "no")
    Handler.note = ""
    return Handler


def test_proof_exploit_idor_and_jwt_success_paths() -> None:
    class Handler(_Quiet):
        posts = 0

        def do_GET(self) -> None:
            if self.path == "/.env":
                _send(self, 200, "JWT_SECRET=test-secret\nDB_PASS=test-db\n")
            elif self.path == "/api/loan-application/1002":
                _send(self, 200, json.dumps({
                    "id": 1002, "applicant": "bob",
                    "amount": 500000, "status": "approved"}))
            elif self.path == "/api/loan-application/999999":
                _send(self, 404, '{"error":"application not found"}')
            else:
                _send(self, 404, "no")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode()
            if self.path == "/api/login":
                _send(self, 200, json.dumps({"token": "tok-test"}),
                      {"Content-Type": "application/json"})
            elif self.path == "/api/loan-application/999999/approve":
                Handler.posts += 1
                assert "test-secret" not in body
                _send(self, 404, '{"error":"application not found"}')
            else:
                _send(self, 404, "no")

    profile = {
        "idor": {
            "resource_path": "/api/loan-application/{id}",
            "login_path": "/api/login", "login_json": True,
            "username": "alice", "password": "alicepw",
        },
        "proof": {
            "idor_foreign_record": {
                "resource_id": 1002,
                "resource_path": "/api/loan-application/{id}",
                "login_path": "/api/login", "login_json": True,
                "username": "alice", "password": "alicepw",
            },
            "jwt_admin_probe": {
                "env_path": "/.env", "secret_key": "JWT_SECRET",
                "approve_path": "/api/loan-application/999999/approve",
                "nonexistent_id": 999999,
            },
        },
    }
    with _serve(Handler) as server:
        ctx = ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                          mode="midfield", exploit_authorized=True,
                          lab_profile=profile, timeout=10)
        idor = proof_exploit(ctx, action="idor_foreign_record",
                             port=server.server_port)
        assert idor.status == "ok"
        assert idor.findings[0]["exploit_status"] == "proved"
        assert idor.findings[0]["record_owner"] == "bob"

        jwt = proof_exploit(ctx, action="jwt_admin_probe",
                            port=server.server_port)
        assert jwt.status == "ok"
        assert jwt.findings[0]["exploit_status"] == "proved"
        assert Handler.posts == 1
        assert "test-secret" not in str(jwt.meta)
        assert "[REDACTED]" in str(jwt.meta)


def test_report_uses_exploitation_heading_and_status_when_consented(tmp_path: Path) -> None:
    state = _report_state(tmp_path)
    state.data["exploit_consent"] = True
    state.data["exploit_consent_utc"] = "2026-11-30T00:00:00Z"
    state.data["stages"][3]["runs"][-1]["findings"].append({
        "type": "confirmed_vuln", "source": "proof_exploit",
        "exploit_status": "proved", "proof": "idor_foreign_record",
        "title": "IDOR exposes another account's record",
        "evidence": "seeded record read", "impact": "cross-account read",
    })
    text = render_markdown(state, {}).read_text()
    assert "Exploitation evidence (authorized, proof-only)" in text
    assert "proof-only exploitation" in text
    assert "**Exploitation status:** `proved`" in text


def test_ssrf_probe_confirms_internal_marker_and_base64() -> None:
    internal = "https://10.10.30.20:9443/internal/admin/healthz"
    encoded = base64.b64encode(internal.encode()).decode()

    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length).decode() or "{}")
            if data.get("username") == "dave":
                _send(self, 200, '{"token":"tok"}',
                      {"Content-Type": "application/json"})
            else:
                _send(self, 401, '{"error":"invalid"}')

        def do_GET(self) -> None:
            if self.headers.get("Authorization") != "Bearer tok":
                _send(self, 401, "no token")
                return
            values = parse_qs(urlsplit(self.path).query)
            value = values.get("provider_url", [""])[0]
            decoded = value
            if value == encoded:
                decoded = base64.b64decode(value).decode()
            if decoded == internal:
                _send(self, 200, '{"ok":true,"service":"corebank-admin"}',
                      {"Content-Type": "application/json"})
            else:
                _send(self, 200, '{"error":"unreachable"}',
                      {"Content-Type": "application/json"})

    with _serve(Handler) as server:
        result = ssrf_probe(_ctx(server.server_port), port=server.server_port,
                            path="/api/fx-rate", param="provider_url",
                            internal_url=internal,
                            control_url="https://example.invalid/mf-control",
                            expected_markers=["corebank-admin"],
                            login_path="/api/login", login_json=True,
                            username="dave", password="pw")
    assert len(result.findings) == 1
    assert "base64" in result.findings[0]["encodings"]


def test_xss_probe_confirms_raw_render_and_rejects_escaped() -> None:
    class RawHandler(_Quiet):
        note = ""

        def do_GET(self) -> None:
            _send(self, 200, f"<p>Note: {RawHandler.note}</p>")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode()
            fields = parse_qs(body)
            if self.path == "/login.php":
                if fields.get("username", [""])[0] == "alice":
                    _send(self, 302, "", {"Location": "/dashboard",
                                          "Set-Cookie": "PHPSESSID=abc; Path=/"})
                else:
                    _send(self, 401, "invalid")
            elif self.path == "/transfer.php":
                RawHandler.note = fields.get("note", [""])[0]
                _send(self, 302, "", {"Location": "/receipt.php?tx=1"})
            else:
                _send(self, 404, "no")

    with _serve(RawHandler) as server:
        result = xss_probe(_ctx(server.server_port, authorized=True),
                           port=server.server_port,
                           login_path="/login.php", username="alice",
                           password="alicepw",
                           path="/transfer.php",
                           fields={"to_user": "bob", "amount": "1", "note": "x"},
                           render_path="/receipt.php?tx={id}", id_regex=r"tx=(\d+)")
    assert len([f for f in result.findings
                if f.get("type") == "confirmed_vuln"]) == 1
    cookie = [f for f in result.findings if f.get("type") == "cookie_issue"]
    assert cookie and set(cookie[0]["missing"]) >= {"HttpOnly", "SameSite"}

    class EscapedHandler(RawHandler):
        def do_GET(self) -> None:
            _send(self, 200, f"<p>Note: {html.escape(RawHandler.note)}</p>")

    with _serve(EscapedHandler) as server:
        result = xss_probe(_ctx(server.server_port, authorized=True),
                           port=server.server_port,
                           login_path="/login.php", username="alice",
                           password="alicepw",
                           path="/transfer.php",
                           fields={"to_user": "bob", "amount": "1", "note": "x"},
                           render_path="/receipt.php?tx={id}", id_regex=r"tx=(\d+)")
    assert not [f for f in result.findings
                if f.get("type") == "confirmed_vuln"]


def test_xss_probe_requires_explicit_proof_consent() -> None:
    result = xss_probe(_ctx(9), port=9, path="/transfer.php",
                       fields={"note": "mf-xss-canary"})
    assert result.status == "error"
    assert "BLOCKED" in result.summary
    assert "consent" in result.summary.lower()


def test_xss_probe_requires_a_configured_lab_profile() -> None:
    ctx = ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",),
                      mode="midfield", exploit_authorized=True)
    result = xss_probe(ctx, port=9, path="/transfer.php",
                       fields={"note": "mf-xss-canary"})
    assert result.status == "error"
    assert "not configured" in result.summary


def test_proof_exploit_requires_consent_and_known_profile() -> None:
    no_consent = ToolContext(target="127.0.0.1", allow_hosts=("127.0.0.1",))
    blocked = proof_exploit(no_consent, action="sqli_admin_session", port=9)
    assert blocked.status == "error"
    assert "not authorized" in blocked.summary

    cb_profile = profile_for("10.10.20.20", 8443, "", "midfield")
    ctx = ToolContext(target="10.10.20.20", allow_hosts=("10.10.20.20",),
                      mode="midfield", exploit_authorized=True,
                      lab_profile=cb_profile)
    unavailable = proof_exploit(ctx, action="sqli_admin_session", port=8443)
    assert unavailable.status == "error"
    assert "not configured" in unavailable.summary


def test_msf_check_and_search_reject_unsafe_input_before_execution() -> None:
    ctx = _ctx(9)
    payload = msf_check(ctx, "payload/linux/x64/meterpreter/reverse_tcp")
    assert payload.status == "error"
    assert "only auxiliary" in payload.summary
    injection = msf_check(ctx, "auxiliary/scanner/http/x; whoami")
    assert injection.status == "error"
    bad_search = msf_search(ctx, "http; whoami")
    assert bad_search.status == "error"
    assert "BLOCKED" in bad_search.summary


def test_idor_probe_confirms_identical_cross_account_body() -> None:
    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length).decode() or "{}")
            user = data.get("username")
            if user in ("alice", "bob"):
                _send(self, 200, json.dumps({"token": "tok-" + user}),
                      {"Content-Type": "application/json"})
            else:
                _send(self, 401, "invalid")

        def do_GET(self) -> None:
            if not self.headers.get("Authorization", "").startswith("Bearer tok-"):
                _send(self, 401, "no")
            elif self.path == "/api/loan-application/1002":
                _send(self, 200, '{"id":1002,"applicant":"bob","amount":5000}',
                      {"Content-Type": "application/json"})
            else:
                _send(self, 404, "no")

    with _serve(Handler) as server:
        result = idor_probe(_ctx(server.server_port), port=server.server_port,
                            resource_path="/api/loan-application/{id}",
                            ids=[1002],
                            login_path="/api/login", login_json=True,
                            username="alice", password="alicepw",
                            username2="bob", password2="bobpw")
    assert len(result.findings) == 1
    assert result.findings[0]["source"] == "idor_probe"


# --------------------------------------------------------------------------
# Context citations / lab scheduling


def test_citations_are_selected_per_finding() -> None:
    chunks = [
        {"source_file": "midfield_assets_applications.txt", "source_type": "asset",
         "chunk_text": "MF-A002 mf-quickpay-01 10.10.10.10 DMZ PHP"},
        {"source_file": "midfield_policy_security.txt", "source_type": "policy",
         "chunk_text": "Security headers CSP HSTS X-Frame-Options are required."},
        {"source_file": "midfield_app_quickpay.txt", "source_type": "policy",
         "chunk_text": "Legacy TLS protocol configuration on tcp/443."},
    ]
    headers = _citations_for_finding(
        {"target": "10.10.10.10", "title": "Missing CSP/HSTS headers",
         "description": "CSP not deployed; HSTS not sent"}, chunks)
    tls = _citations_for_finding(
        {"target": "10.10.10.10", "title": "Legacy TLS 1.0 accepted",
         "description": "TLS protocol configuration"}, chunks)
    assert "midfield_policy_security.txt" in headers
    assert "midfield_app_quickpay.txt" in tls
    assert headers != tls


def test_lab_profile_schedules_ssrf_xss_and_idor_for_lab_targets() -> None:
    for mode in ("midfield", "company"):
        qp = profile_for("10.10.10.10", 443, "", mode)
        assert qp["xss"]["path"] == "/transfer.php"
        assert qp["idor"]["resource_path"] == "/history.php?id={id}"
        cb = profile_for("10.10.20.20", 8443, "", mode)
        assert cb["ssrf"]["path"] == "/api/fx-rate"
        nl = profile_for("10.10.20.10", 8443, "", mode)
        assert nl["sqli"]["params"] == {"q": "probe"}
    assert profile_for("10.10.99.99", 443, "", "company") == {}


def test_stage4_plan_uses_lab_profile_tools() -> None:
    class State:
        data = {
            "target": "10.10.10.10:443", "scope_hosts": [],
            "mode": "midfield", "company": "", "kb_collection": None,
            "context_enabled": True, "vhost": "", "exploit_consent": True,
        }

        def stage(self, n: int) -> dict[str, Any]:
            if n == 1:
                return {"runs": [{"findings": [{"type": "open_port", "port": 443}]}]}
            return {"runs": [{"findings": []}]}

        def finish_run(self, *args: Any, **kwargs: Any) -> None:
            return None

    class Runner:
        strict = False

        def drive(self, *args: Any, **kwargs: Any):
            self.args = args
            self.kwargs = kwargs
            return "summary", [], "test"

    runner = Runner()
    agents_mod._stage_exploit(State(), runner, lambda *args: None)
    names = [name for name, _ in runner.args[3]]
    assert {"auth_bypass_probe", "sqli_probe", "xss_probe", "idor_probe",
            "proof_exploit"} <= set(names)
    assert "REAL EXPLOITATION IS AUTHORIZED" in runner.args[1]
    required = [desc for desc, _ in runner.kwargs["requirements"]]
    assert any("IDOR" in desc for desc in required)
    assert any("XSS" in desc for desc in required)


def test_primary_port_prefers_explicit_target_then_tls(tmp_path: Path) -> None:
    from vapt_app import agents as agents_mod
    from vapt_app.state import PipelineState

    state = PipelineState.create(target="10.10.10.10:443",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    state.begin_run(1)
    state.finish_run(1, "recon", [
        {"type": "http_service", "host": "10.10.10.10", "port": 80},
        {"type": "http_service", "host": "10.10.10.10", "port": 443},
    ])
    assert agents_mod._primary_port(state) == 443

    plain = PipelineState.create(target="10.10.10.10",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    plain.begin_run(1)
    plain.finish_run(1, "recon", [
        {"type": "http_service", "host": "10.10.10.10", "port": 80},
        {"type": "http_service", "host": "10.10.10.10", "port": 443},
    ])
    assert agents_mod._primary_port(plain) == 443


def test_idor_probe_uses_documented_lab_profile_args() -> None:
    seen: list[str] = []

    class Handler(_Quiet):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)
            _send(self, 302, "ok", {"Location": "/dashboard",
                                    "Set-Cookie": "sess=alice; Path=/"})

        def do_GET(self) -> None:
            seen.append(self.path)
            if self.path.startswith("/history.php?id="):
                _send(self, 200, '{"tx":1,"owner":"alice"}')
            else:
                _send(self, 404, "no")

    with _serve(Handler) as server:
        ctx = _ctx(server.server_port)
        ctx.lab_profile = profile_for("10.10.10.10", 443, "", "company")
        result = idor_probe(
            ctx, port=server.server_port, resource_path="/wrong/{id}",
            ids=[99], login_path="/wrong", username="x", password="x",
            username2="y", password2="y")
    assert "/history.php?id=1" in seen
    assert "/wrong/99" not in seen
    assert any(f.get("source") == "idor_probe" for f in result.findings)


def test_ssrf_probe_uses_documented_lab_profile_args(monkeypatch) -> None:
    calls: list[str] = []

    def fake_login(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "headers": {}, "status": 200, "set_cookies": []}

    def fake_exchange(host: str, port: int, scheme: str, method: str,
                      path: str, body: Any = None,
                      headers: Any = None) -> tuple[int, str, list, str]:
        calls.append(path)
        if "10.10.30.20" in path:
            return 200, '{"service":"corebank-admin"}', [], ""
        return 200, "control", [], ""

    monkeypatch.setattr(exploit_tools, "_login_session", fake_login)
    monkeypatch.setattr(exploit_tools, "_http_exchange", fake_exchange)
    ctx = _ctx(9999)
    ctx.lab_profile = profile_for("10.10.20.20", 8443, "", "company")
    result = ssrf_probe(
        ctx, port=9999, path="/wrong", param="wrong",
        internal_url="https://169.254.169.254/latest",
        control_url="http://example.invalid/control",
        expected_markers=["WRONG"], login_path="/wrong", username="x",
        password="x")
    assert any("/api/fx-rate" in path for path in calls)
    assert result.findings
    assert result.findings[0]["path"] == "/api/fx-rate"
