"""Evidence-chain tests: persisted tool captures, hashes and report rendering."""

from __future__ import annotations

import json
from pathlib import Path

from org_rag_phase1.src.tools.base import ToolResult
from vapt_app.state import PipelineState


def test_tool_result_evidence_is_sanitized_and_hashed() -> None:
    result = ToolResult(
        name="fake_probe",
        command="fake_probe https://10.10.10.10:443",
        status="ok",
        started_utc="2026-12-01T00:00:00Z",
        duration_s=0.25,
        stdout="JWT_SECRET=super-secret-value\nDB_PASS=nl_db_2026\nstatus ok\n",
        stderr="",
        summary="fake finding",
        findings=[{"type": "confirmed_vuln", "path": "/.git/HEAD",
                   "evidence": "HTTP 200 with Git artifact content"}],
        provenance="python-analyzer",
        meta={"captures": [{
            "label": "probe",
            "control": False,
            "status_code": 200,
            "request": "GET /.git/HEAD HTTP/1.0",
            "response": "HTTP/1.0 200\r\nref: refs/heads/main\n",
            "body_sha256": "abc123",
        }]},
    )
    result.evidence_id = "ev-fake-1"

    record = result.to_evidence(args={"port": 443})

    assert record["evidence_id"] == "ev-fake-1"
    assert record["tool"] == "fake_probe"
    assert record["args"] == {"port": 443}
    assert record["captures"][0]["label"] == "probe"
    assert "super-secret-value" not in json.dumps(record)
    assert "nl_db_2026" not in json.dumps(record)
    assert "[REDACTED]" in record["stdout_tail"]


def test_state_persists_tool_evidence_on_the_run(tmp_path: Path) -> None:
    state = PipelineState.create(target="10.10.10.10:443",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    state.begin_run(1)
    state.record_event(1, "tool_call", {
        "tool": "web_path_check", "args": {"paths": ["/.git/HEAD"]},
        "driver": "test",
    })
    state.record_event(1, "tool_result", {
        "tool": "web_path_check",
        "status": "ok",
        "summary": "1 confirmed",
        "findings": [{"type": "confirmed_vuln", "path": "/.git/HEAD"}],
        "evidence": {
            "evidence_id": "ev-123",
            "tool": "web_path_check",
            "status": "ok",
            "args": {"paths": ["/.git/HEAD"]},
            "captures": [{
                "label": "/.git/HEAD",
                "status_code": 200,
                "request": "GET /.git/HEAD HTTP/1.0",
                "response": "HTTP/1.0 200\r\nref: refs/heads/main\n",
                "body_sha256": "deadbeef",
            }],
        },
    })
    state.finish_run(1, "recon", [{"type": "confirmed_vuln",
                                   "path": "/.git/HEAD",
                                   "evidence_id": "ev-123"}])

    run = PipelineState(state.session_id, base_dir=tmp_path).stage(1)["runs"][-1]
    assert run["tool_results"][-1]["evidence_id"] == "ev-123"
    assert run["evidence"][0]["captures"][0]["label"] == "/.git/HEAD"


def test_runner_emits_evidence_for_each_tool_result() -> None:
    from org_rag_phase1.src.tools.base import ToolContext
    from vapt_app.runner import StageRunner

    def fake_tool(_ctx, **kwargs):
        return ToolResult(
            name="fake_tool", command="fake_tool", status="ok",
            started_utc="2026-12-01T00:00:00Z", duration_s=0.0,
            summary="fake evidence",
            findings=[{"type": "confirmed_vuln", "path": "/x"}],
            meta={"captures": [{"request": "GET /x", "response": "HTTP/1.0 200"}]},
        )

    events = []
    runner = StageRunner(ToolContext(target="10.10.10.10",
                                    allow_hosts=("10.10.10.10",)),
                         "http://127.0.0.1:9/v1", "offline",
                         strict=False, driver_label="fallback-deterministic")
    runner.bind_tools({"fake_tool": fake_tool}, {"fake_tool": {
        "parameters": {"type": "object", "properties": {}}}})
    summary, steps, driver = runner._run_fallback(
        [("fake_tool", {"x": 1})], "RECON", lambda k, p: events.append((k, p)))

    assert "fake evidence" in summary
    assert steps[0].evidence_id.startswith("ev-")
    result_events = [p for k, p in events if k == "tool_result"]
    assert result_events[0]["evidence"]["evidence_id"] == steps[0].evidence_id


def test_capture_exchange_has_structured_labels_and_hashes() -> None:
    from org_rag_phase1.src.tools.exploit_tools import _capture_exchange

    cap = _capture_exchange("GET", "/history.php?id=1 as B", 200, "",
                            "transaction 1", label="B", control=False)
    assert cap["label"] == "B"
    assert cap["control"] is False
    assert cap["status_code"] == 200
    assert cap["body_sha256"]
    assert cap["request"].startswith("GET /history.php")
    assert cap["response"].startswith("HTTP/1.0 200")


def test_report_renders_linked_evidence_chain(tmp_path: Path) -> None:
    from vapt_app.report import render_markdown

    state = PipelineState.create(target="10.10.10.10:443",
                                 scope_hosts=["10.10.10.10"],
                                 base_dir=tmp_path)
    for st in state.data["stages"]:
        st["status"] = "approved"
    state.data["stages"][3]["status"] = "awaiting_review"
    state.data["stages"][3]["runs"] = [{
        "summary": "confirmed git exposure",
        "tool_results": [], "events": [],
        "findings": [{"type": "confirmed_vuln", "path": "/.git/HEAD",
                      "title": "Git exposure", "evidence_id": "ev-git"}],
        "evidence": [{
            "evidence_id": "ev-git", "tool": "web_path_check",
            "command": "GET /.git/HEAD", "status": "ok",
            "captures": [{"label": "probe", "status_code": 200,
                          "request": "GET /.git/HEAD HTTP/1.0",
                          "response": "HTTP/1.0 200\r\nref: refs/heads/main",
                          "body_sha256": "abc"}],
        }],
    }]

    text = render_markdown(state, {}, "").read_text(encoding="utf-8")

    assert "Evidence chain" in text
    assert "ev-git" in text
    assert "ref: refs/heads/main" in text
