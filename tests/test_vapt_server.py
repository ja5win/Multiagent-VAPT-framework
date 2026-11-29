"""FastAPI layer tests: sessions, gate 409s, notes, artifacts, kb endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from vapt_app import server as server_mod
from vapt_app.server import app

client = TestClient(app)


def _new_session() -> str:
    r = client.post("/api/sessions", json={
        "target": "10.10.20.30:8080", "scope_hosts": ["10.10.20.30"]})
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
