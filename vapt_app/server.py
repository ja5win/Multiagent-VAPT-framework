"""FastAPI backend for the human-in-the-loop 5-agent VAPT app.

Endpoints (all JSON unless noted):
  GET  /                          — dark UI (static/)
  GET  /api/model                 — local-LLM reachability probe (honest status)
  POST /api/sessions              — create pipeline session (target/scope/domain)
  GET  /api/sessions              — list
  GET  /api/sessions/{sid}        — full stage/run view
  POST /api/sessions/{sid}/stage/{n}/approve   — human gate (HITL)
  POST /api/sessions/{sid}/stage/{n}/notes     — operator notes
  GET  /api/sessions/{sid}/stage/{n}/run       — text/event-stream live run
  GET  /api/sessions/{sid}/files/{name}        — artifact (md/pdf/json)
  POST /api/sessions/{sid}/exploit-consent      — explicit proof-only exploitation consent
  POST /api/sessions/{sid}/documents            — company-mode upload + consent
  POST /api/sessions/{sid}/analyse              — background document analysis
  GET  /api/sessions/{sid}/analysis             — analysis progress/result
  GET  /api/sessions/{sid}/kb                   — per-session KB stats
  POST /api/sessions/{sid}/writeup              — HTB writeup reference
  POST /api/sessions/{sid}/preflight            — target reachability probe
  GET  /api/kb                   — shared RAG index stats
  POST /api/kb/reseed             — re-ingest + rebuild the org index
"""

from __future__ import annotations

import json
import logging
import queue
import socket
import threading
import time
from pathlib import Path

import requests
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
from org_rag_phase1.src.index import index_stats, reset_collection
from org_rag_phase1.src.ingest import ingest_all
from org_rag_phase1.src.index import index_chunks
from org_rag_phase1.src.tools.base import ToolContext, normalize_vhost
from org_rag_phase1.src.agents.recon import check_target_allowed
from vapt_app import agents
from vapt_app import documents as docmod
from vapt_app.state import (MODE_COMPANY, MODE_EVALUATION, MODE_MIDFIELD,
                            MODES, PENDING, PipelineError, PipelineState)

logger = logging.getLogger(__name__)

app = FastAPI(title="Context-Aware VAPT Pipeline", version="2.0")
STATIC_DIR = Path(__file__).resolve().parent / "static"
_NO_CACHE_UI = {"/", "/index.html", "/app.css", "/app.js"}


@app.middleware("http")
async def no_cache_ui(request, call_next):
    """The UI is served from an open browser tab during demos; never let a
    stale app.js keep rendering the previous version after a server restart."""
    response = await call_next(request)
    if request.url.path in _NO_CACHE_UI:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

# one stage at a time per session (ui + api share this lock table)
_RUNNING: dict[str, bool] = {}
_ANALYSING: dict[str, bool] = {}
_LOCK = threading.Lock()


class SessionIn(BaseModel):
    target: str = Field(..., examples=["10.10.20.10:8443"])
    scope_hosts: list[str] = Field(default_factory=list, examples=[["10.10.20.10"]])
    domain: str = ""
    operator: str = "vapt-op"
    mode: str = MODE_MIDFIELD
    company: str = ""
    machine_name: str = ""
    vhost: str = ""


class NotesIn(BaseModel):
    note: str = ""
    notes: str = ""


class ExploitConsentIn(BaseModel):
    consent: bool = False
    acknowledgement: str = ""


class WriteupIn(BaseModel):
    writeup: str = ""


def _session(sid: str) -> PipelineState:
    try:
        return PipelineState(sid)
    except FileNotFoundError:
        raise HTTPException(404, f"no such pipeline session: {sid}")


def _check_host(target: str, scope_hosts: list[str]) -> None:
    """Session targets must pass the same RFC1918/lab scope rule as tools.
    Accepts bare hosts or host:port (the tools split the port themselves)."""
    def check(v: str, what: str) -> None:
        if not v.strip():
            raise HTTPException(400, f"{what} not entered — type a target "
                                     f"host[:port], e.g. 10.10.20.10:8443")
        host = v.split("//")[-1].rsplit(":", 1)[0].split("/")[0].strip()
        if host.count(".") == 0 and host.count(":") == 0:
            raise HTTPException(400, f"{what} refused: empty host in {v!r}")
        try:
            check_target_allowed(host)
        except ValueError as exc:
            raise HTTPException(400, f"{what} '('{host}') refused by scope "
                                     f"policy: {exc}")
    check(target, "target")
    for h in scope_hosts:
        check(h, f"scope host {h}")


@app.get("/api/model")
def model_status() -> dict:
    """Probe the configured OpenAI-compatible LLM."""
    probe = {"base_url": LLM_BASE_URL, "model": LLM_MODEL, "reachable": False,
             "error": None}
    headers = ({"Authorization": f"Bearer {LLM_API_KEY}"}
               if LLM_API_KEY else {})
    try:
        r = requests.post(f"{LLM_BASE_URL.rstrip('/')}/chat/completions",
                          json={"model": LLM_MODEL, "messages": [{"role": "user",
                                 "content": "reply ok"}], "max_tokens": 4},
                          timeout=15, headers=headers)
        probe["reachable"] = r.status_code == 200
        if not probe["reachable"]:
            probe["error"] = f"HTTP {r.status_code}"
    except requests.RequestException as exc:
        probe["error"] = f"{type(exc).__name__}: {exc}"
    return probe


@app.post("/api/sessions")
def create_session(body: SessionIn) -> dict:
    if body.mode not in MODES:
        raise HTTPException(400, f"unknown mode {body.mode!r}; expected one of {MODES}")
    _check_host(body.target, body.scope_hosts)
    try:
        body.vhost = normalize_vhost(body.vhost)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    state = PipelineState.create(
        target=body.target,
        scope_hosts=body.scope_hosts,
        domain=body.domain,
        operator=body.operator,
        mode=body.mode,
        company=body.company,
        machine_name=body.machine_name,
        vhost=body.vhost,
    )
    return state.public_view()


@app.get("/api/sessions")
def list_sessions() -> list[dict]:
    return PipelineState.list_sessions()


@app.get("/api/sessions/{sid}")
def get_session(sid: str) -> dict:
    return _session(sid).public_view()


@app.post("/api/sessions/{sid}/exploit-consent")
def set_exploit_consent(sid: str, body: ExploitConsentIn) -> dict:
    """Record the operator's explicit authorization for proof-only exploitation.

    Only the disposable Midfield lab is eligible. The flag is revocable until
    Stage 4 starts, and it never widens the target scope or permits destructive
    actions. Without it Stage 4 runs verification-only.
    """
    state = _session(sid)
    if state.data.get("mode") != MODE_MIDFIELD:
        raise HTTPException(409, "proof exploitation is only available in "
                                 "midfield lab mode")
    if _running(sid):
        raise HTTPException(409, "a stage is currently running in this session")
    if body.consent and body.acknowledgement.strip() != "proof-only":
        raise HTTPException(400, "consent must acknowledge the proof-only policy")
    state.data["exploit_consent"] = bool(body.consent)
    state.data["exploit_consent_utc"] = (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if body.consent else None)
    state.data["exploit_policy"] = "proof-only"
    state.save()
    return state.public_view()


@app.post("/api/sessions/{sid}/documents")
async def upload_documents(sid: str, files: list[UploadFile] = File(...),
                           consent: bool = Form(False)) -> dict:
    state = _session(sid)
    if state.data.get("mode") != MODE_COMPANY:
        raise HTTPException(409, "document upload is only available in company mode")
    if any(st.get("status") != PENDING for st in state.data.get("stages") or []):
        raise HTTPException(409, "documents cannot be replaced after the pipeline "
                                 "has started")
    if not consent:
        raise HTTPException(400, "explicit consent to send document excerpts to "
                                 "the configured LLM is required")
    if _analysis_running(sid) or _running(sid):
        raise HTTPException(409, "this session is already busy")
    if not files:
        raise HTTPException(400, "no files supplied")
    if len(files) > docmod.MAX_FILES:
        raise HTTPException(400, f"too many files (max {docmod.MAX_FILES})")

    payloads: list[tuple[str, bytes]] = []
    total = 0
    for upload in files:
        name = upload.filename or "document.txt"
        suffix = Path(name).suffix.lower()
        if suffix not in docmod.SUPPORTED_EXTENSIONS:
            raise HTTPException(400, f"{name}: unsupported type {suffix or '(none)'}")
        data = await upload.read()
        total += len(data)
        if total > docmod.MAX_TOTAL_BYTES:
            raise HTTPException(400, "upload exceeds the total size limit")
        payloads.append((name, data))

    docmod.reset_workspace(state)
    saved: list[dict] = []
    try:
        for name, data in payloads:
            saved.append(docmod.save_uploaded_document(state, name, data))
    except ValueError as exc:
        docmod.reset_workspace(state)
        raise HTTPException(400, str(exc))
    state.data["documents"] = saved
    state.data["consent"] = True
    state.data["analysis"] = {
        "status": "ready",
        "progress": 0,
        "completed": 0,
        "total": len(saved),
        "documents": [],
        "summary": "",
        "company_brief": "",
        "error": None,
        "started_utc": None,
        "finished_utc": None,
    }
    state.save()
    return {"documents": saved, "analysis": state.data["analysis"]}


@app.post("/api/sessions/{sid}/analyse")
def analyse_session(sid: str) -> dict:
    state = _session(sid)
    if state.data.get("mode") != MODE_COMPANY:
        raise HTTPException(409, "document analysis is only available in company mode")
    if _analysis_running(sid) or _running(sid):
        raise HTTPException(409, "this session is already busy")
    if not state.data.get("documents"):
        raise HTTPException(409, "upload documents before running analysis")
    with _LOCK:
        _ANALYSING[sid] = True
    state.data["analysis"] = {
        **(state.data.get("analysis") or {}),
        "status": "running",
        "progress": 0,
        "completed": 0,
        "total": len(state.data.get("documents") or []),
        "error": None,
        "started_utc": None,
        "finished_utc": None,
    }
    state.save()

    def work() -> None:
        try:
            docmod.analyse_documents(state, LLM_BASE_URL, LLM_MODEL, LLM_API_KEY)
        except Exception as exc:          # noqa: BLE001 - background boundary
            logger.warning("document analysis failed for %s: %s", sid, exc)
        finally:
            try:
                (Path(state.dir) / "analysis.md").write_text(
                    docmod.analysis_markdown(state.data.get("analysis") or {}),
                    encoding="utf-8")
            except OSError:
                pass
            with _LOCK:
                _ANALYSING.pop(sid, None)

    threading.Thread(target=work, daemon=True).start()
    return state.public_view()


@app.get("/api/sessions/{sid}/analysis")
def get_analysis(sid: str) -> dict:
    state = _session(sid)
    return {"analysis": state.data.get("analysis") or {},
            "documents": state.data.get("documents") or [],
            "kb_ready": state.data.get("kb_ready", False)}


@app.get("/api/sessions/{sid}/kb")
def session_kb(sid: str) -> dict:
    state = _session(sid)
    collection = state.data.get("kb_collection") or ""
    if not collection:
        return {"total_chunks": 0, "source_type_counts": {},
                "business_unit_counts": {}, "context_enabled": False}
    stats = index_stats(collection)
    stats["context_enabled"] = bool(state.data.get("context_enabled", True))
    return stats


@app.post("/api/sessions/{sid}/writeup")
def save_writeup(sid: str, body: WriteupIn) -> dict:
    state = _session(sid)
    state.data["writeup"] = body.writeup[:200000]
    state.save()
    return {"writeup_chars": len(state.data["writeup"])}


@app.post("/api/sessions/{sid}/preflight")
def preflight(sid: str) -> dict:
    state = _session(sid)
    raw = str(state.data.get("target") or "").strip()
    host = raw.split("//")[-1].split("/")[0]
    port = 80
    if host.count(":") == 1:
        host, port_s = host.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            port = 80
    try:
        with socket.create_connection((host, port), timeout=4):
            return {"reachable": True, "host": host, "port": port, "error": None}
    except OSError as exc:
        return {"reachable": False, "host": host, "port": port,
                "error": f"{type(exc).__name__}: {exc}"}


@app.post("/api/sessions/{sid}/stage/{n}/approve")
def approve_stage(sid: str, n: int, body: NotesIn) -> dict:
    state = _session(sid)
    if _running(sid):
        raise HTTPException(409, "a stage is currently running in this session")
    try:
        state.approve(n, body.notes or body.note)
    except PipelineError as exc:
        raise HTTPException(409, str(exc))
    return state.public_view()


@app.post("/api/sessions/{sid}/stage/{n}/notes")
def add_notes(sid: str, n: int, body: NotesIn) -> dict:
    state = _session(sid)
    try:
        state.add_note(n, body.note or body.notes)
    except PipelineError as exc:
        raise HTTPException(404, str(exc))
    return state.public_view()


def _running(sid: str) -> bool:
    with _LOCK:
        return _RUNNING.get(sid, False)


def _analysis_running(sid: str) -> bool:
    with _LOCK:
        return _ANALYSING.get(sid, False)


@app.get("/api/sessions/{sid}/stage/{n}/run")
def run_stage_stream(sid: str, n: int) -> StreamingResponse:
    state = _session(sid)
    if _running(sid) or _analysis_running(sid):
        raise HTTPException(409, f"session {sid} is already busy")
    try:
        state.assert_can_run(n)          # HARD human-in-the-loop gate
    except PipelineError as exc:
        raise HTTPException(409, str(exc))
    with _LOCK:
        _RUNNING[sid] = True

    q: "queue.Queue[str | None]" = queue.Queue()

    def emit(kind: str, payload: dict) -> None:
        if kind != "stage_done":
            state.record_event(n, kind, payload)
        q.put(f"event: {kind}\ndata: {json.dumps(payload, default=str)}\n\n")

    def work() -> None:
        try:
            result = agents.run_stage(state, n, LLM_BASE_URL, LLM_MODEL, emit)
            emit("stage_done", {"stage": n, "result": result})
        except Exception as exc:          # noqa: BLE001 — stream boundary
            emit("log", {"line": f"internal error: {exc}"})
            emit("stage_done", {"stage": n, "error": str(exc)})
        finally:
            q.put(None)
            with _LOCK:
                _RUNNING.pop(sid, None)

    threading.Thread(target=work, daemon=True).start()

    def gen():
        while True:
            item = q.get()
            if item is None:
                break
            yield item
        yield "event: done\ndata: {}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@app.get("/api/sessions/{sid}/files/{name}")
def session_file(sid: str, name: str) -> StreamingResponse:
    """Serves only whitelisted artifact types from the session directory."""
    directory = Path("data/pipeline") / sid
    path = (directory / name).resolve()
    if not path.is_file() or path.parent != directory.resolve():
        raise HTTPException(404, "no such artifact")
    if path.suffix not in (".md", ".pdf", ".json") or ".." in name:
        raise HTTPException(400, "artifact type not served")
    media = {".pdf": "application/pdf", ".md": "text/markdown",
             ".json": "application/json"}[path.suffix]
    return StreamingResponse(path.open("rb"), media_type=media,
                             headers={"Content-Disposition":
                                      f'inline; filename="{path.name}"'})


@app.get("/api/kb")
def kb_status() -> dict:
    return index_stats()


@app.post("/api/kb/reseed")
def kb_reseed() -> dict:
    """Re-ingest data/raw/*.md + *.json sidecars and rebuild the index."""
    reset_collection()
    chunks = ingest_all()
    n = index_chunks(chunks, reset=False)
    return {"chunks_indexed": n, "stats": index_stats()}


app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True),
          name="ui")
