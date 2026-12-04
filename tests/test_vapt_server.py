"""FastAPI layer tests: sessions, gate 409s, notes, artifacts, kb endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from vapt_app import server as server_mod
from vapt_app.server import app

client = TestClient(app)


def _new_session() -> str:
    r = client.post("/api/sessions", json={
        "target": "10.10.20.10:8443", "scope_hosts": ["10.10.20.10"]})
    assert r.status_code == 200, r.text
    return r.json()["session_id"]


def test_create_session_rejects_public_target() -> None:
    r = client.post("/api/sessions", json={"target": "8.8.8.8"})
    assert r.status_code == 400
    assert "scope" in str(r.json()["detail"]).lower()


def test_hitl_gate_blocks_undeclared_stages() -> None:
    sid = _new_session()
    r = client.get(f"/api/sessions/{sid}/stage/2/run")
    assert r.status_code == 409
    assert "approved" in r.json()["detail"]


def test_approve_before_run_is_rejected() -> None:
    sid = _new_session()
    r = client.post(f"/api/sessions/{sid}/stage/2/approve", json={})
    assert r.status_code == 409
    assert "nothing to approve" in r.json()["detail"]


def test_session_persisted_and_listed() -> None:
    sid = _new_session()
    r = client.get(f"/api/sessions/{sid}")
    assert r.status_code == 200
    names = [s["name"] for s in r.json()["stages"]]
    assert names == ["RECON", "SCANNING", "PRIORITIZE", "EXPLOIT", "REPORT"]
    listing = client.get("/api/sessions")
    assert any(s["session_id"] == sid for s in listing.json())


def test_notes_endpoint_accumulates() -> None:
    sid = _new_session()
    client.post(f"/api/sessions/{sid}/stage/1/notes", json={"note": "first"})
    r = client.post(f"/api/sessions/{sid}/stage/1/notes", json={"note": "second"})
    assert r.status_code == 200
    notes = r.json()["stages"][0]["notes"]
    assert "first" in notes and "second" in notes


def test_audit_artifact_download() -> None:
    sid = _new_session()
    r = client.get(f"/api/sessions/{sid}/files/state.json")
    assert r.status_code == 200
    assert "stages" in r.json()
    r2 = client.get(f"/api/sessions/{sid}/files/../../state.json")
    assert r2.status_code in (400, 404)      # no traversal


def test_model_probe_sends_bearer_key(monkeypatch) -> None:
    captured: dict = {}

    class _Resp:
        status_code = 200

    def fake_post(url: str, **kwargs) -> _Resp:
        captured.update(url=url, **kwargs)
        return _Resp()

    monkeypatch.setattr(server_mod.requests, "post", fake_post)
    monkeypatch.setattr(server_mod, "LLM_API_KEY", "test-key")
    probe = server_mod.model_status()
    assert probe["reachable"] is True
    assert captured["headers"]["Authorization"] == "Bearer test-key"


def test_model_and_kb_endpoints(monkeypatch) -> None:
    class _Resp:
        status_code = 200

    monkeypatch.setattr(server_mod.requests, "post",
                        lambda *args, **kwargs: _Resp())
    r = client.get("/api/model")
    assert r.status_code == 200
    assert r.json()["model"]
    assert r.json()["reachable"] is True
    rkb = client.get("/api/kb")
    assert rkb.status_code == 200
    assert rkb.json().get("total_chunks", 0) >= 10


def test_unknown_session_404() -> None:
    assert client.get("/api/sessions/nope").status_code == 404


# --------------------------------------------------------------------------
# engagement modes / document upload


def _new_mode_session(tmp_path, monkeypatch, mode: str, company: str = "") -> str:
    from vapt_app import state as state_mod
    monkeypatch.setattr(state_mod, "PIPELINE_DIR", tmp_path)
    r = client.post("/api/sessions", json={
        "target": "10.10.10.10:443", "scope_hosts": ["10.10.10.10"],
        "mode": mode, "company": company,
    })
    assert r.status_code == 200, r.text
    return r.json()["session_id"]


def test_company_session_requires_documents_before_stage_one(tmp_path, monkeypatch) -> None:
    sid = _new_mode_session(tmp_path, monkeypatch, "company", "Acme Bank")
    r = client.get(f"/api/sessions/{sid}")
    data = r.json()
    assert data["mode"] == "company"
    assert data["company"] == "Acme Bank"
    assert data["kb_ready"] is False
    assert data["kb_collection"].startswith("org_")
    assert client.get(f"/api/sessions/{sid}/stage/1/run").status_code == 409


def test_exploit_consent_is_opt_in_and_midfield_only(tmp_path, monkeypatch) -> None:
    sid = _new_mode_session(tmp_path, monkeypatch, "midfield")
    data = client.get(f"/api/sessions/{sid}").json()
    assert data["exploit_consent"] is False

    missing_ack = client.post(f"/api/sessions/{sid}/exploit-consent",
                              json={"consent": True, "acknowledgement": ""})
    assert missing_ack.status_code == 400

    granted = client.post(f"/api/sessions/{sid}/exploit-consent",
                          json={"consent": True,
                                "acknowledgement": "proof-only"})
    assert granted.status_code == 200, granted.text
    data = granted.json()
    assert data["exploit_consent"] is True
    assert data["exploit_policy"] == "proof-only"
    assert data["exploit_consent_utc"]

    revoked = client.post(f"/api/sessions/{sid}/exploit-consent",
                          json={"consent": False, "acknowledgement": ""})
    assert revoked.status_code == 200
    assert revoked.json()["exploit_consent"] is False

    company = _new_mode_session(tmp_path, monkeypatch, "company", "Acme Bank")
    refused = client.post(f"/api/sessions/{company}/exploit-consent",
                          json={"consent": True,
                                "acknowledgement": "proof-only"})
    assert refused.status_code == 409


def test_upload_requires_consent_and_company_mode(tmp_path, monkeypatch) -> None:
    sid = _new_mode_session(tmp_path, monkeypatch, "company", "Acme Bank")
    r = client.post(f"/api/sessions/{sid}/documents",
                    files=[("files", ("policy.txt", b"policy", "text/plain"))],
                    data={"consent": "false"})
    assert r.status_code == 400
    assert "consent" in r.text.lower()

    mid = _new_mode_session(tmp_path, monkeypatch, "midfield")
    r2 = client.post(f"/api/sessions/{mid}/documents",
                     files=[("files", ("policy.txt", b"policy", "text/plain"))],
                     data={"consent": "true"})
    assert r2.status_code == 409


def test_company_upload_marks_analysis_ready(tmp_path, monkeypatch) -> None:
    from vapt_app import documents as docmod
    sid = _new_mode_session(tmp_path, monkeypatch, "company", "Acme Bank")
    monkeypatch.setattr(docmod, "reset_workspace", lambda state: None)
    r = client.post(f"/api/sessions/{sid}/documents",
                    files=[("files", ("policy.txt",
                                      b"Acme PCI-DSS security policy",
                                      "text/plain"))],
                    data={"consent": "true"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["documents"][0]["filename"] == "policy.txt"
    assert body["analysis"]["status"] == "ready"
    assert body["analysis"]["total"] == 1

    r2 = client.get(f"/api/sessions/{sid}/analysis")
    assert r2.status_code == 200
    assert r2.json()["analysis"]["status"] == "ready"


def test_upload_blocked_after_pipeline_started(tmp_path, monkeypatch) -> None:
    from vapt_app.state import PipelineState
    sid = _new_mode_session(tmp_path, monkeypatch, "company", "Acme Bank")
    state = PipelineState(sid)
    state.data["kb_ready"] = True
    state.begin_run(1)
    r = client.post(f"/api/sessions/{sid}/documents",
                    files=[("files", ("policy.txt", b"policy", "text/plain"))],
                    data={"consent": "true"})
    assert r.status_code == 409
    assert "cannot be replaced" in r.text


def test_evaluation_mode_is_no_longer_accepted(tmp_path, monkeypatch) -> None:
    from vapt_app import state as state_mod
    monkeypatch.setattr(state_mod, "PIPELINE_DIR", tmp_path)
    r = client.post("/api/sessions", json={
        "target": "10.10.10.10:443", "scope_hosts": ["10.10.10.10"],
        "mode": "evaluation",
    })
    assert r.status_code == 400
    assert "unknown mode" in r.text


def _seed_finished_run(sid: str, stage: int = 1) -> None:
    from vapt_app.state import PipelineState
    state = PipelineState(sid)
    state.begin_run(stage)
    state.finish_run(stage, "seed run", [], driver="fallback-deterministic")


def test_approve_after_run_does_not_require_a_check() -> None:
    sid = _new_session()
    _seed_finished_run(sid)
    r = client.post(f"/api/sessions/{sid}/stage/1/approve", json={})
    assert r.status_code == 200
    assert r.json()["stages"][0]["status"] == "approved"
    assert client.post(f"/api/sessions/{sid}/stage/1/check").status_code in (404, 405)
