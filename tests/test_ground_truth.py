"""Ground-truth checks: deterministic stage evaluation plus the API wrapper."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from vapt_app import checker as checker_mod
from vapt_app import server as server_mod
from vapt_app import state as state_mod
from vapt_app.ground_truth import (evaluate_stage, load_ground_truth,
                                   resolve_profile)
from vapt_app.report import render_markdown
from vapt_app.server import app
from vapt_app.state import PipelineState

client = TestClient(app)


def _run(*findings):
    return {"findings": list(findings)}


def _f(**kwargs):
    base = {"type": "vuln", "severity": "HIGH", "path": "/"}
    base.update(kwargs)
    return base


def _profile(target, vhost=""):
    return resolve_profile(load_ground_truth(), target, vhost)


def test_catalog_covers_documented_lab_routes() -> None:
    gt = load_ground_truth()
    assert gt["version"]
    assert gt["profiles"]
    for target, vhost in (
        ("10.10.10.10", ""),
        ("10.10.10.5", ""),
        ("10.10.10.5", "neolend.midfield.lab"),
        ("10.10.10.5", "corebank.midfield.lab"),
        ("10.10.20.10", ""),
        ("10.10.20.20", ""),
        ("10.10.30.20", ""),
    ):
        profile = resolve_profile(gt, target, vhost)
        assert profile, (target, vhost)
        assert set(profile["stages"]) >= {"1", "2", "3", "4"}
    assert resolve_profile(gt, "10.10.10.10:443", "")["host"] == "10.10.10.10"
    assert resolve_profile(gt, "10.10.10.99") is None


def test_quickpay_recon_passes_with_observed_ports() -> None:
    result = evaluate_stage(_profile("10.10.10.10"), 1, _run(
        {"type": "open_port", "port": 80},
        {"type": "http_service", "port": 443},
    ))
    assert result["status"] == "pass", result
    assert result["summary"]["matched"] == result["summary"]["required"]
    assert not result["missing"]


def test_recon_missing_port_is_partial_and_false_claim_fails() -> None:
    result = evaluate_stage(_profile("10.10.10.10"), 1, _run(
        {"type": "open_port", "port": 443},
    ))
    assert result["status"] == "partial"
    assert any(m["id"] == "QP-RECON-80" for m in result["missing"])

    false_port = evaluate_stage(_profile("10.10.30.20"), 1, _run(
        {"type": "open_port", "port": 22},
    ))
    assert false_port["status"] == "fail"
    assert false_port["forbidden"]


def test_scan_required_optional_and_forbidden_claims() -> None:
    result = evaluate_stage(_profile("10.10.10.10"), 2, _run(
        _f(title="exposed .git repository", path="/.git/HEAD",
           severity="CRITICAL", detail="HTTP 200"),
        {"type": "tls_issue", "severity": "MEDIUM",
         "evidence": "TLS 1.0 accepted 10 cipher suite(s)"},
        _f(title="random extra", path="/robots.txt", severity="INFO"),
    ))
    assert result["status"] == "pass", result
    assert result["extras"]

    missing = evaluate_stage(_profile("10.10.10.10"), 2, _run(
        {"type": "tls_issue", "evidence": "TLS 1.1 accepted"},
    ))
    assert missing["status"] == "partial"
    assert any(m["id"] == "QP-005" for m in missing["missing"])

    forbidden = evaluate_stage(_profile("10.10.10.5", "neolend.midfield.lab"),
                               4, _run(
        {"type": "confirmed_vuln", "title": "Exposed environment file",
         "path": "/.env", "evidence": "HTTP 200"},
    ))
    assert forbidden["status"] == "fail"
    assert any(f["id"] == "NL-WAF-ENV-FALSE" for f in forbidden["forbidden"])


def test_prioritize_checks_priority_constraints() -> None:
    result = evaluate_stage(_profile("10.10.10.10"), 3, _run(
        {"title": "exposed .git repository", "path": "/.git/HEAD",
         "adjusted_priority": "P1 - Immediate"},
        {"title": "legacy_tls_1_0", "path": "",
         "adjusted_priority": "P3 - Moderate"},
    ))
    assert result["status"] == "pass", result

    wrong = evaluate_stage(_profile("10.10.10.10"), 3, _run(
        {"title": "exposed .git repository", "path": "/.git/HEAD",
         "adjusted_priority": "P3 - Moderate"},
        {"title": "legacy_tls_1_0", "path": "",
         "adjusted_priority": "P3 - Moderate"},
    ))
    assert wrong["status"] == "fail"
    assert wrong["mismatched"]


def test_exploit_consent_gates_proof_expectations() -> None:
    base = _run(
        {"type": "confirmed_vuln", "path": "/.git/HEAD",
         "title": "Exposed .git repository artifact"},
        {"type": "confirmed_vuln", "path": "/login.php",
         "evidence": "tautology payload returned HTTP 302"},
        {"type": "confirmed_vuln", "path": "/history.php?id=4",
         "evidence": "account B received the same body"},
    )
    no_consent = evaluate_stage(_profile("10.10.10.10"), 4, base,
                                exploit_consent=False)
    assert no_consent["status"] == "pass", no_consent
    assert no_consent["summary"]["skipped_by_consent"] >= 1

    consent = evaluate_stage(_profile("10.10.10.10"), 4, base,
                             exploit_consent=True)
    assert consent["status"] == "partial"
    assert any(m["requires_consent"] for m in consent["missing"])


def test_waf_route_is_vhost_specific() -> None:
    neolend = evaluate_stage(_profile("10.10.10.5", "neolend.midfield.lab"),
                             2, _run(
        {"type": "auth_form", "title": "Login/password form present",
         "path": "/"},
        {"type": "web_endpoint", "title": "JavaScript API endpoint",
         "path": "/api/login"},
    ))
    assert neolend["status"] == "pass", neolend
    corebank = evaluate_stage(_profile("10.10.10.5", "corebank.midfield.lab"),
                              2, _run(
        {"type": "vuln", "title": "exposed git repository artifact",
         "path": "/git/HEAD"},
    ))
    assert corebank["status"] == "pass", corebank
    assert evaluate_stage(_profile("10.10.10.5"), 2,
                          _run())["status"] == "not_applicable"


# --------------------------------------------------------------------------
# API


def _new_session(tmp_path: Path, monkeypatch, mode: str = "midfield") -> str:
    monkeypatch.setattr(state_mod, "PIPELINE_DIR", tmp_path)
    r = client.post("/api/sessions", json={
        "target": "10.10.10.10:443", "scope_hosts": ["10.10.10.10"],
        "mode": mode,
    })
    assert r.status_code == 200, r.text
    return r.json()["session_id"]


def _seed_stage2(tmp_path: Path, sid: str, findings) -> PipelineState:
    state = PipelineState(sid, base_dir=tmp_path)
    state.begin_run(1)
    state.finish_run(1, "recon", [
        {"type": "open_port", "port": 80},
        {"type": "http_service", "port": 443},
    ])
    state.approve(1)
    state.begin_run(2)
    state.finish_run(2, "scan", findings)
    return state


def test_check_endpoint_persists_advisory_result(tmp_path, monkeypatch) -> None:
    sid = _new_session(tmp_path, monkeypatch)
    state = _seed_stage2(tmp_path, sid, [
        {"type": "vuln", "title": "exposed .git repository",
         "path": "/.git/HEAD", "severity": "CRITICAL"},
        {"type": "tls_issue", "evidence": "TLS 1.0 accepted"},
    ])
    monkeypatch.setattr(checker_mod, "explain_check",
                        lambda *args, **kwargs: "Matched the planted .git and TLS findings.")
    r = client.post(f"/api/sessions/{sid}/stage/2/check")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pass"
    assert body["explanation"].startswith("Matched")
    assert body["gt_version"]
    assert body["gt_sha256"]
    assert body["model"] == server_mod.LLM_MODEL
    assert client.get(f"/api/sessions/{sid}").json()["stages"][1]["status"] == "awaiting_review"
    check = PipelineState(sid, base_dir=tmp_path).stage(2)["runs"][-1]["check"]
    assert check["status"] == "pass"

    again = client.post(f"/api/sessions/{sid}/stage/2/check")
    assert again.status_code == 200
    assert again.json()["checked_utc"]


def test_check_endpoint_requires_a_run_and_landing_stage(tmp_path, monkeypatch) -> None:
    sid = _new_session(tmp_path, monkeypatch)
    assert client.post(f"/api/sessions/{sid}/stage/1/check").status_code == 409
    assert client.post(f"/api/sessions/{sid}/stage/5/check").status_code == 400


def test_check_refuses_non_midfield_and_unknown_target(tmp_path, monkeypatch) -> None:
    company = _new_session(tmp_path, monkeypatch, mode="company")
    assert client.post(f"/api/sessions/{company}/stage/1/check").status_code == 409

    monkeypatch.setattr(state_mod, "PIPELINE_DIR", tmp_path)
    r = client.post("/api/sessions", json={
        "target": "10.10.10.99:443", "scope_hosts": ["10.10.10.99"],
        "mode": "midfield",
    })
    sid = r.json()["session_id"]
    state = PipelineState(sid, base_dir=tmp_path)
    state.begin_run(1)
    state.finish_run(1, "recon", [{"type": "open_port", "port": 443}])
    body = client.post(f"/api/sessions/{sid}/stage/1/check")
    assert body.status_code == 200
    assert body.json()["status"] == "not_available"


def test_report_includes_persisted_checks(tmp_path) -> None:
    state = PipelineState.create(target="10.10.10.10:443",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    state.begin_run(1)
    state.finish_run(1, "recon", [
        {"type": "open_port", "port": 80},
        {"type": "http_service", "port": 443},
    ])
    check = evaluate_stage(_profile("10.10.10.10"), 1, {
        "findings": [{"type": "open_port", "port": 80},
                     {"type": "http_service", "port": 443}],
    })
    check["gt_version"] = "test-v1"
    state.stage(1)["runs"][-1]["check"] = check
    state.save()

    text = render_markdown(state, {}).read_text()
    assert "## Ground-truth checks (advisory)" in text
    assert "| 1 | `pass`" in text
    assert "test-v1" in text


def test_check_survives_model_outage(tmp_path, monkeypatch) -> None:
    sid = _new_session(tmp_path, monkeypatch)
    _seed_stage2(tmp_path, sid, [
        {"type": "vuln", "title": "exposed .git repository",
         "path": "/.git/HEAD", "severity": "CRITICAL"},
        {"type": "tls_issue", "evidence": "TLS 1.0 accepted"},
    ])

    def _offline(*args, **kwargs):
        raise RuntimeError("model offline")

    monkeypatch.setattr(checker_mod, "explain_check", _offline)
    r = client.post(f"/api/sessions/{sid}/stage/2/check")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "pass"
    assert "unavailable" in (body.get("explanation") or "").lower()
