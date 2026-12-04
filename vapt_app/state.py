"""Pipeline state machine: 5 stages, hard human-in-the-loop gates.

The state file is the single source of truth (``data/pipeline/<id>/state.json``):
stages may only move pending -> running -> awaiting_review -> approved, and a
stage refuses to run while its predecessor is not approved. Notes and manual
corrections an analyst adds are persisted with the stage, so the report agent
can cite them later."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from org_rag_phase1.config import COLLECTION_NAME
from org_rag_phase1.src.tools.registry import STAGE_NAMES

PIPELINE_DIR = Path(__file__).resolve().parent.parent / "data" / "pipeline"

PENDING = "pending"
RUNNING = "running"
AWAITING_REVIEW = "awaiting_review"
APPROVED = "approved"

MODE_MIDFIELD = "midfield"
MODE_COMPANY = "company"
MODES = (MODE_MIDFIELD, MODE_COMPANY)

LOCK = threading.RLock()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class PipelineError(RuntimeError):
    """Caller-visible pipeline violation (gate not passed, unknown stage...)."""


def new_state(target: str, scope_hosts: list[str] | None = None,
              domain: str = "", company: str = "",
              operator: str = "vapt-op", mode: str = MODE_MIDFIELD,
              vhost: str = "", kb_collection: str | None = None) -> dict[str, Any]:
    mode = mode if mode in MODES else MODE_MIDFIELD
    session_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid4().hex[:4]}"
    if not company:
        company = "Midfield Capital" if mode == MODE_MIDFIELD else "Uploaded company"
    if mode == MODE_COMPANY:
        collection = kb_collection or f"org_{session_id}"
    elif mode == MODE_MIDFIELD:
        collection = COLLECTION_NAME
    else:
        collection = ""
    return {
        "session_id": session_id,
        "created_utc": _now(),
        "company": company,
        "mode": mode,
        "vhost": vhost,
        "target": target,
        "scope_hosts": list(scope_hosts or []),
        "domain": domain,
        "operator": operator,
        "stages": [
            {"n": i + 1, "name": name, "status": PENDING,
             "runs": [], "notes": "", "approved_utc": None}
            for i, name in enumerate(STAGE_NAMES)
        ],
        "kb_collection": collection,
        "kb_ready": mode == MODE_MIDFIELD,
        "context_enabled": True,
        "kb_seeded": False,
        "analysis": {"status": "not_required" if mode != MODE_COMPANY else "idle"},
        "documents": [],
        "consent": False,
        "exploit_consent": False,
        "exploit_consent_utc": None,
        "exploit_policy": "proof-only",
    }


class PipelineState:
    """JSON-backed session store with the gate rule baked in."""

    def __init__(self, session_id: str, base_dir: Path | None = None):
        self.dir = (base_dir or PIPELINE_DIR) / session_id
        self.path = self.dir / "state.json"
        self.session_id = session_id
        self.dir.mkdir(parents=True, exist_ok=True)
        if not self.path.is_file():
            raise FileNotFoundError(f"no such pipeline session: {session_id}")
        self._load()

    # -- persistence ---------------------------------------------------------
    def _load(self) -> None:
        with LOCK, self.path.open() as fh:
            self.data = json.load(fh)
        defaults = {
            "mode": MODE_MIDFIELD,
            "vhost": "",
            "kb_collection": COLLECTION_NAME,
            "kb_ready": True,
            "context_enabled": True,
            "analysis": {"status": "not_required"},
            "documents": [],
            "consent": False,
            "exploit_consent": False,
            "exploit_consent_utc": None,
            "exploit_policy": "proof-only",
        }
        for key, value in defaults.items():
            self.data.setdefault(key, value)

    def save(self) -> None:
        with LOCK, self.path.open("w") as fh:
            json.dump(self.data, fh, indent=1)

    @classmethod
    def create(cls, base_dir: Path | None = None, **kwargs: Any) -> "PipelineState":
        data = new_state(**kwargs)
        base = base_dir or PIPELINE_DIR
        inst = cls.__new__(cls)
        inst.session_id = data["session_id"]
        inst.data = data
        inst.dir = base / data["session_id"]
        inst.path = inst.dir / "state.json"
        inst.dir.mkdir(parents=True, exist_ok=True)
        inst.save()
        return inst

    @staticmethod
    def list_sessions(base_dir: Path | None = None) -> list[dict[str, Any]]:
        base = base_dir or PIPELINE_DIR
        out = []
        if base.is_dir():
            for d in sorted(base.iterdir(), reverse=True):
                f = d / "state.json"
                if f.is_file():
                    try:
                        data = json.loads(f.read_text())
                    except (OSError, json.JSONDecodeError):
                        continue
                    if data.get("mode") == "evaluation":
                        continue
                    data["_has_report"] = (d / f"report_{d.name}.md").is_file()
                    out.append(data)
        out.sort(key=lambda s: (s.get("_has_report", False),
                                s.get("session_id", "")), reverse=True)
        return out

    # -- stage access --------------------------------------------------------
    def stage(self, n: int) -> dict[str, Any]:
        for st in self.data["stages"]:
            if st["n"] == n:
                return st
        raise PipelineError(f"no stage {n}")

    def status(self, n: int) -> str:
        return self.stage(n)["status"]

    # -- gate rules ----------------------------------------------------------
    def assert_can_run(self, n: int) -> None:
        if n == 1:
            if (self.data.get("mode") == MODE_COMPANY
                    and not self.data.get("kb_ready")):
                raise PipelineError(
                    "company mode: upload and analyse the organization's "
                    "documents before running stage 1"
                )
            return
        prev = self.stage(n - 1)
        if prev["status"] != APPROVED:
            raise PipelineError(
                f"human-in-the-loop gate: stage {n - 1} ({prev['name']}) must be "
                "approved by the VAPT operator before this stage may run"
            )

    def begin_run(self, n: int) -> None:
        with LOCK:
            self.assert_can_run(n)
            st = self.stage(n)
            st["status"] = RUNNING
            st.setdefault("runs", []).append(
                {"started_utc": _now(), "tool_results": [], "summary": "",
                 "findings": [], "events": [], "evidence": []})
            self.save()

    def current_run(self, n: int) -> dict[str, Any]:
        st = self.stage(n)
        runs = st.get("runs") or []
        if not runs:
            raise PipelineError(f"stage {n} has no run record yet")
        return runs[-1]

    def record_event(self, n: int, kind: str, payload: dict[str, Any]) -> None:
        """Persist one streamed event so the UI can rebuild the console and
        tool-result panels after a reload or stage switch."""
        with LOCK:
            try:
                run = self.current_run(n)
            except PipelineError:
                return
            events = run.setdefault("events", [])
            events.append({"kind": kind, "payload": payload, "utc": _now()})
            if kind == "tool_result":
                tool = payload.get("tool", "?")
                call: dict[str, Any] = {}
                for prev in reversed(events[:-1]):
                    body = prev.get("payload") or {}
                    if prev.get("kind") == "tool_call" and body.get("tool") == tool:
                        call = body
                        break
                evidence = payload.get("evidence")
                evidence_id = ""
                if isinstance(evidence, dict):
                    evidence_id = str(evidence.get("evidence_id") or "")
                    if evidence_id:
                        bucket = run.setdefault("evidence", [])
                        if not any(e.get("evidence_id") == evidence_id for e in bucket):
                            bucket.append(evidence)
                run.setdefault("tool_results", []).append({
                    "name": tool,
                    "status": payload.get("status", "ok"),
                    "summary": payload.get("summary", ""),
                    "args": call.get("args"),
                    "driver": call.get("driver"),
                    "findings_count": len(payload.get("findings") or []),
                    "evidence_id": evidence_id,
                })
            self.save()

    def finish_run(self, n: int, summary: str, findings: list[dict[str, Any]],
                   artifact: str | None = None,
                   driver: str | None = None) -> None:
        with LOCK:
            run = self.current_run(n)
            run["finished_utc"] = _now()
            run["summary"] = summary
            run["findings"] = findings
            if artifact:
                run["artifact"] = artifact
            if driver:
                run["driver"] = driver
            self.stage(n)["status"] = AWAITING_REVIEW
            self.save()

    def fail_run(self, n: int, error: str) -> None:
        with LOCK:
            run = self.current_run(n)
            run["finished_utc"] = _now()
            run["summary"] = f"failed: {error}"
            self.stage(n)["status"] = PENDING   # re-runnable after failure
            self.save()

    def approve(self, n: int, notes: str = "") -> None:
        with LOCK:
            st = self.stage(n)
            if st["status"] not in (AWAITING_REVIEW, APPROVED):
                raise PipelineError(
                    f"stage {n} is '{st['status']}' — nothing to approve yet; "
                    "run it first"
                )
            st["status"] = APPROVED
            st["approved_utc"] = _now()
            if notes:
                st["notes"] = notes
            self.save()

    def add_note(self, n: int, note: str) -> None:
        with LOCK:
            st = self.stage(n)
            st["notes"] = ((st.get("notes") or "") + "\n" + note.lstrip()).strip()
            self.save()

    def public_view(self) -> dict[str, Any]:
        return self.data
