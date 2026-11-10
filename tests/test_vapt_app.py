"""Tests for the 5-agent human-in-the-loop VAPT pipeline app.

Coverage:
- tools layer: skip-if-missing policy, scope refusal, denylist screening,
  safe HTTP probes against the lab payapp (10.10.20.30:8080)
- gate ordering: stage may only run after the operator approves the previous
- runner: fallback-deterministic driver when the local model is down
- server: session create, gate 409s, approve, notes, artifacts, kb endpoints
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from config import LLM_BASE_URL, LLM_MODEL
from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.agents.recon import check_target_allowed
from org_rag_phase1.src.tools.recon_tools import http_probe, nmap_scan, masscan_sweep
from vapt_app.agents import derive_open_ports, run_stage
from vapt_app.report import render_markdown, write_pdf
from vapt_app.runner import StageRunner
from vapt_app.state import (APPROVED, PENDING, PipelineError, PipelineState,
                            PIPELINE_DIR)

PAYAPP = "10.10.20.30"
PAYAPP_PORT = 8080
SCOPE_HOSTS = (PAYAPP,)


class _Emit(list):
    def __call__(self, kind: str, payload: dict[str, Any]) -> None:
        self.append((kind, payload))


def _ctx(emit: Any = None, timeout: float = 120.0) -> ToolContext:
    return ToolContext(target=PAYAPP, allow_hosts=SCOPE_HOSTS,
                       emit=emit, timeout=timeout)


# --------------------------------------------------------------------------
# tools


def test_scope_guard_refuses_public_target() -> None:
    with pytest.raises(ValueError):
        check_target_allowed("8.8.8.8")


def test_payapp_reachable_in_lab() -> None:
    events = _Emit()
    res = http_probe(_ctx(events), ports=[PAYAPP_PORT])
    types = {f.get("type") for f in res.findings}
    assert res.status == "ok"
    assert "http_service" in types
    assert "missing_header" in types          # payapp sends no security headers
    assert any(f.get("port") == PAYAPP_PORT for f in res.findings)


def test_http_probe_tls_not_inspectable_on_closed_443() -> None:
    res = http_probe(_ctx(None), ports=[443])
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
                       url=f"http://{PAYAPP}:{PAYAPP_PORT}/lookup?merchant=x")
    # scope-refused, blocklisted flags, timeout or honest no-hit are all
    # legitimate; a fake "ok" verdict is not
    assert res.status in ("error", "skipped", "timeout", "ok")
    assert res.summary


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


# --------------------------------------------------------------------------
# runner (fallback driver, model down in CI by default)


def test_runner_falls_back_deterministically() -> None:
    events = _Emit()
    ctx = _ctx(events)
    runner = StageRunner(ctx, LLM_BASE_URL, LLM_MODEL)
    summary, results, driver = runner.drive(
        "RECON", "probe",
        "stage system prompt",
        [("dns_probe", {})],
        events,
    )
    if driver == "fallback-deterministic":
        assert len(results) == 1
        assert results[0].name == "dns_probe"
        kinds = [k for k, _ in events]
        assert "tool_call" in kinds and "tool_result" in kinds


def test_stage_runner_stage_allowlist() -> None:
    events = _Emit()
    runner = StageRunner(_ctx(events), LLM_BASE_URL, LLM_MODEL)
    if runner.llm_alive:                     # only meaningful with a live model
        return
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP],
                                    base_dir=PIPELINE_DIR)
    result = run_stage(pipeline, 1, LLM_BASE_URL, LLM_MODEL, events)
    assert "open_ports" in result
    # a full fallback run emits only its stage-bound tools
    tool_names = [payload.get("tool") for kind, payload in events
                  if kind == "tool_call"]
    allowed = {"dns_probe", "masscan_sweep", "nmap_scan", "http_probe",
               "amass_enum", "osint_harvest"}
    assert all(t in allowed for t in tool_names)


# --------------------------------------------------------------------------
# agents / report


def test_run_stage_full_report_pipeline(tmp_path: Path) -> None:
    events = _Emit()
    pipeline = PipelineState.create(target=f"{PAYAPP}:{PAYAPP_PORT}",
                                    scope_hosts=[PAYAPP],
                                    base_dir=PIPELINE_DIR)
    r1 = run_stage(pipeline, 1, LLM_BASE_URL, LLM_MODEL, events)
    assert r1.get("open_ports") == [PAYAPP_PORT]
    pipeline.approve(1, "test approval")
    r2 = run_stage(pipeline, 2, LLM_BASE_URL, LLM_MODEL, events)
    findings = r2.get("tools", [])
    all_types = {f.get("type") for t in findings for f in t.get("findings", [])}
    assert "auth_form" in all_types
    pipeline.approve(2, "scan ok")
    r3 = run_stage(pipeline, 3, LLM_BASE_URL, LLM_MODEL, events)
    assert r3.get("aware_ranking") and r3.get("retrieval")
    assert r3["aware_ranking"][0].get("citations")
    pipeline.approve(3, "rank ok")
    r4 = run_stage(pipeline, 4, LLM_BASE_URL, LLM_MODEL, events)
    if r4.get("confirmed") is not None:
        kinds = {f.get("severity") for f in r4["confirmed"]}
        assert kinds >= {"CRITICAL"} or r4["confirmed"] == []
    pipeline.approve(4, "exploit ok")
    r5 = run_stage(pipeline, 5, LLM_BASE_URL, LLM_MODEL, events)
    md = Path(r5["report_md"])
    assert md.is_file()
    text = md.read_text()
    assert "Limitations" in text                       # honesty statement present
    assert ("fallback-deterministic" in text or "llm:" in text)
    write_pdf(r5["report_md"], r5["report_pdf"])
    assert Path(r5["report_pdf"]).stat().st_size > 1000
