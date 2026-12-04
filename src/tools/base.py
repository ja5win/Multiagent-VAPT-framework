"""Shared plumbing for the VAPT pipeline tool layer.

Design rules (enforced here, never left to the LLM):

- **Skip-if-missing**: every binary-backed tool resolves via ``shutil.which``
  first. A missing executable is an auditable ``skipped`` ToolResult, never an
  error and never silently ignored.
- **Scope guardrail**: every tool runs against a target that passed
  ``check_target_allowed`` (RFC1918/lab-only) in the session context. Tools
  receive the target they were called with — the caller's context is checked
  again here so a single session cannot drift off-scope.
- **Non-destructive defaults**: forbidden-flag denylists per tool family.
  Exploitation tools (sqlmap/metasploit/ffuf) may only *confirm*, they cannot
  shell, dump or persist.
- **Structured output**: every execution returns a serialized ``ToolResult``
  with a machine-readable ``findings`` list plus a human-readable summary —
  this is what the LLM loop reads and the report agent cites.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from org_rag_phase1.src.agents.recon import check_target_allowed

DEFAULT_TIMEOUT = 240.0
_VHOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?"
    r"(?::[0-9]{1,5})?$")


def normalize_vhost(value: str | None) -> str:
    """Validate an operator-supplied virtual host / Host header value.

    The request still connects to the session target; only the HTTP ``Host``
    header changes. Reject schemes, paths, whitespace and CR/LF so a vhost can
    never become header injection.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).netloc
    text = text.split("/", 1)[0]
    if not _VHOST_RE.fullmatch(text):
        raise ValueError(
            f"invalid vhost {value!r}: expected a hostname or host:port "
            "without scheme, path, whitespace or control characters")
    return text


# --------------------------------------------------------------------------
# Evidence redaction


_SECRET_LINE_RE = re.compile(
    r"(?im)^(\s*(?:[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PASS|TOKEN|API[_-]?KEY|"
    r"PRIVATE[_-]?KEY)[A-Z0-9_]*)\s*[:=]\s*).*$")
_SECRET_QUERY_RE = re.compile(
    r"(?i)((?:password|passwd|pass|token|secret|api[_-]?key)=)[^&\s]+")


def _redact_text(value: Any) -> str:
    text = str(value or "")
    text = _SECRET_LINE_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    return _SECRET_QUERY_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)


def _redact_obj(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if re.search(r"(?i)(password|passwd|pass|secret|token|api[_-]?key|"
                         r"private[_-]?key)", str(key)):
                out[key] = "[REDACTED]"
            else:
                out[key] = _redact_obj(item)
        return out
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, str):
        return _redact_text(value)
    return value


# --------------------------------------------------------------------------
# Result object


@dataclass
class ToolResult:
    """What one tool execution produced (also the SSE/memory payload)."""

    name: str
    command: str
    status: str            # ok | skipped | error | timeout
    started_utc: str
    duration_s: float
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    summary: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    provenance: str = "binary"     # binary | python-analyzer
    meta: dict[str, Any] = field(default_factory=dict)
    evidence_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "command": self.command,
            "status": self.status,
            "started_utc": self.started_utc,
            "duration_s": round(self.duration_s, 3),
            "exit_code": self.exit_code,
            "stdout_tail": self.stdout[-4000:],
            "stderr_tail": self.stderr[-2000:],
            "summary": self.summary,
            "findings": self.findings,
            "provenance": self.provenance,
            "meta": self.meta,
            "evidence_id": self.evidence_id,
        }

    def to_evidence(self, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return the reviewable, secret-redacted record for this execution.

        Raw captures are kept by the probe tools in ``meta["captures"]``.  The
        LLM only ever receives the compact summary; this record is for the
        deterministic evidence checker and the human reviewer.
        """
        captures = []
        for cap in (self.meta.get("captures") or []):
            if isinstance(cap, dict):
                captures.append(_redact_obj(cap))
        return {
            "evidence_id": self.evidence_id,
            "tool": self.name,
            "command": _redact_text(self.command)[:1000],
            "args": _redact_obj(args or {}),
            "status": self.status,
            "started_utc": self.started_utc,
            "duration_s": round(self.duration_s, 3),
            "exit_code": self.exit_code,
            "provenance": self.provenance,
            "captures": captures,
            "stdout_tail": _redact_text(self.stdout[-4000:]),
            "stderr_tail": _redact_text(self.stderr[-2000:]),
            "findings_count": len(self.findings),
        }


# --------------------------------------------------------------------------
# Execution helpers


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _missing_binary(tool: str, required: list[str]) -> ToolResult | None:
    """A ToolResult('skipped') when any required binary is not installed."""
    have = {b: shutil.which(b) for b in required}
    missing = [b for b, path in have.items() if path is None]
    if missing:
        return ToolResult(
            name=tool,
            command=f"skip:{tool}",
            status="skipped",
            started_utc=_now(),
            duration_s=0.0,
            summary=f"tool not installed: {', '.join(missing)} — skipped (skip-if-missing policy)",
        )
    return None


def _run_subprocess(
    tool: str,
    argv: list[str],
    timeout: float,
    deny_flags: tuple[str, ...] = (),
) -> tuple[ToolResult, list[str]]:
    """Run argv after deny-flag screening. Returns (result, blocked_flags)."""
    command_str = " ".join(argv)
    blocked = [f for f in deny_flags if f in command_str]
    if blocked:
        return ToolResult(
            name=tool,
            command=command_str,
            status="error",
            started_utc=_now(),
            duration_s=0.0,
            summary=f"BLOCKED by safety policy — forbidden flags removed from the call: {', '.join(blocked)}",
        ), blocked
    started = time.time()
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout,
        )
        status = "ok" if proc.returncode == 0 else "error"
        return ToolResult(
            name=tool,
            command=command_str,
            status=status,
            started_utc=_now(),
            duration_s=time.time() - started,
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            summary=f"{tool} exit {proc.returncode} ({proc.stdout.count(chr(10))} stdout lines)",
        ), []
    except subprocess.TimeoutExpired:
        return ToolResult(
            name=tool, command=command_str, status="timeout",
            started_utc=_now(), duration_s=timeout,
            summary=f"{tool} killed after {timeout}s timeout",
        ), []
    except FileNotFoundError:
        return ToolResult(
            name=tool, command=command_str, status="skipped",
            started_utc=_now(), duration_s=0.0,
            summary="tool binary vanished mid-call — skipped",
        ), []


# --------------------------------------------------------------------------
# Context passed to every tool


@dataclass
class ToolContext:
    """Per-call execution context — carries the scope boundary and vhost."""

    target: str                 # allowed IP/hostname (already scope-checked)
    allow_hosts: tuple[str, ...] = ()
    emit: Callable[[str, dict[str, Any]], None] | None = None
    timeout: float = DEFAULT_TIMEOUT
    vhost: str = ""             # optional Host header for vhost-routed targets
    mode: str = ""              # engagement mode (midfield/company/evaluation)
    exploit_authorized: bool = False   # explicit proof-only consent recorded
    lab_profile: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.vhost = normalize_vhost(self.vhost)

    def request_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        """Headers for every HTTP probe; Host is set only when a vhost is in use."""
        headers = {"Host": self.vhost} if self.vhost else {}
        if extra:
            headers.update({k: v for k, v in extra.items() if v is not None})
        return headers

    def checked_target(self, requested: str | None = None) -> str:
        """The tool's requested target must live inside the session scope."""
        candidate = requested or self.target
        allowed = check_target_allowed(candidate)   # raises when off-scope
        scope = {self.target, *self.allow_hosts}
        if self.target not in ("", None) and allowed != self.target:
            for host in scope:
                try:
                    if check_target_allowed(host) == allowed:
                        return allowed
                except ValueError:
                    continue
            raise ValueError(
                f"target {allowed} is outside this session's scope "
                f"({self.target})"
            )
        return allowed

    def log(self, event: str, payload: dict[str, Any]) -> None:
        if self.emit is not None:
            self.emit(event, payload)
