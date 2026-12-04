"""LLM tool-calling agent loop that powers each pipeline stage.

One loop for all five agents:
    system prompt + stage tools (JSON schema) -> OpenAI-compatible
    /v1/chat/completions -> model returns a tool call or the stage summary ->
    wrapper executes through the safety rails -> result goes back into the
    conversation -> repeat (bounded).

The runner is deliberately strict about the *protocol* while leaving tool
choice and ordering to the model:

- schemas are normalized so ``required`` is inside ``parameters``;
- invalid arguments are returned to the model as actionable tool errors;
- a stage contract can request missing evidence/tool coverage before a final
  summary is accepted;
- live runs can fail visibly instead of silently falling back (strict mode).

When the model is genuinely unreachable and strict mode is off, the
**deterministic fallback plan** for the stage runs instead and the run is
honestly labelled ``driver=fallback-deterministic``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import time
from typing import Any, Callable

import requests

from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.tools.registry import ALL_SCHEMAS, ALL_TOOLS, STAGE_TOOLS

import config


def _auth_headers() -> dict[str, str]:
    """Bearer auth when an OpenAI-compatible endpoint requires a key
    (config.LLM_API_KEY or the LLM_API_KEY env var)."""
    key = os.getenv("LLM_API_KEY", config.LLM_API_KEY)
    return {"Authorization": f"Bearer {key}"} if key else {}

MAX_LLM_STEPS = config.VAPT_LLM_MAX_STEPS
MAX_CALLS_PER_STAGE = config.VAPT_MAX_CALLS_PER_STAGE
LLM_CALL_TIMEOUT = 240.0     # CPU-served local models can be slow mid-loop

Emitter = Callable[[str, dict[str, Any]], None]
Requirement = tuple[str, Callable[[list[ToolResult]], bool]]


def _normalized_parameters(spec: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a tool's parameter schema with required fields in the
    place the OpenAI/Groq function schema expects them.

    Several tools historically kept ``required`` beside ``parameters``. That
    makes the model-side schema say every argument is optional, so the model
    can omit critical values (for example ``sqli_probe.params``). Normalizing
    here fixes every tool at once without mutating the registry.
    """
    params = copy.deepcopy(spec.get("parameters") or {})
    if not isinstance(params, dict):
        params = {"type": "object", "properties": {}}
    params.setdefault("type", "object")
    if not isinstance(params.get("properties"), dict):
        params["properties"] = {}
    required: list[str] = []
    if isinstance(params.get("required"), list):
        required.extend(str(x) for x in params["required"])
    top_level = spec.get("required")
    if isinstance(top_level, list):
        required.extend(str(x) for x in top_level)
    if required:
        params["required"] = list(dict.fromkeys(required))
    return params


def _descriptor(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": spec.get("description", ""),
            "parameters": _normalized_parameters(spec),
        },
    }


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _validate_value(value: Any, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    expected = schema.get("type")
    if isinstance(expected, str) and not _type_ok(value, expected):
        return [f"{path} must be {expected}"]
    if isinstance(expected, list):
        if not any(_type_ok(value, str(t)) for t in expected):
            return [f"{path} must be one of {expected}"]

    if "enum" in schema and value not in (schema.get("enum") or []):
        errors.append(f"{path} must be one of {schema['enum']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path} must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path} must be <= {schema['maximum']}")

    if isinstance(value, dict):
        required = schema.get("required") or []
        for key in required:
            if key not in value:
                errors.append(f"{path}.{key} is required")
        props = schema.get("properties") or {}
        if "minProperties" in schema and len(value) < int(schema["minProperties"]):
            errors.append(f"{path} must contain at least {schema['minProperties']} item(s)")
        for key, item in value.items():
            if key in props and isinstance(props[key], dict):
                errors.extend(_validate_value(item, props[key], f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}.{key} is not allowed")
            elif isinstance(schema.get("additionalProperties"), dict):
                errors.extend(_validate_value(item, schema["additionalProperties"],
                                              f"{path}.{key}"))
    elif isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            errors.append(f"{path} must contain at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > int(schema["maxItems"]):
            errors.append(f"{path} must contain at most {schema['maxItems']} item(s)")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                errors.extend(_validate_value(item, item_schema, f"{path}[{idx}]"))
    return errors


def validate_tool_args(name: str, args: Any, spec: dict[str, Any]) -> list[str]:
    """Validate model-supplied arguments before any tool executes."""
    if not isinstance(args, dict):
        return [f"{name} arguments must be a JSON object"]
    return _validate_value(args, _normalized_parameters(spec), name)


def _compact_for_llm(result: ToolResult) -> dict[str, Any]:
    """LLM-loop payload: summaries + trimmed findings, no raw stdout."""
    findings = []
    for f in result.findings[:10]:
        row = {k: v for k, v in f.items() if k in (
            "type", "host", "port", "title", "detail", "severity", "cve",
            "cvss", "cvss_hint", "summary", "status_code", "server", "header",
            "technologies", "evidence", "issue", "path", "param", "signature",
            "source", "source_file", "source_type", "adjusted_priority",
            "context_risk", "sla_days", "dead_end", "citations",
            "business_impact", "epss", "url", "module", "parameters",
            "exploit_status", "proof", "impact", "resource_id", "record_owner",
            "encoding", "records_seen", "admin_path", "nonexistent_id")}
        for k, v in row.items():
            row[k] = str(v)[:200]
        findings.append(row)
    return {
        "tool": result.name,
        "command": result.command[:300],
        "status": result.status,
        "exit_code": result.exit_code,
        "summary": result.summary,
        "findings_summary": findings,
        "note": ("full stdout kept in the session artifact; not included here "
                 "to keep the conversation small"),
    }


def _retry_delay(headers: dict[str, str], attempt: int) -> float:
    for header in ("Retry-After", "x-ratelimit-reset-tokens"):
        value = headers.get(header)
        if not value:
            continue
        try:
            return min(max(float(value), 1.0), 65.0)
        except ValueError:
            total = 0.0
            for amount, unit in re.findall(r"([0-9.]+)(ms|h|m|s)", value):
                total += float(amount) * {"ms": 0.001, "s": 1.0,
                                          "m": 60.0, "h": 3600.0}[unit]
            if total:
                return min(max(total, 1.0), 65.0)
    return min(2 ** attempt, 30.0)


def llm_chat(messages: list[dict[str, Any]], tools: list[tuple[str, dict[str, Any]]] | None,
             base_url: str, model: str, timeout: float = 90.0) -> dict[str, Any]:
    """OpenAI-compatible chat call; returns the assistant message (may carry
    ``tool_calls``). Raises requests.RequestException when the model is down."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.2,
        "stream": False,
    }
    if tools:
        payload["tools"] = [_descriptor(name, spec) for name, spec in tools]
        payload["tool_choice"] = "auto"
    url = f"{base_url.rstrip('/')}/chat/completions"
    corrections = 0
    for attempt in range(4):
        try:
            resp = requests.post(url, json=payload, timeout=timeout,
                                 headers=_auth_headers())
        except requests.RequestException:
            if attempt < 3:
                time.sleep(_retry_delay({}, attempt))
                continue
            raise
        body = getattr(resp, "text", "") or ""
        if (resp.status_code in (400, 422) and tools
                and "tool_use_failed" in body and corrections < 2):
            corrections += 1
            names = ", ".join(name for name, _ in tools)
            messages.append({"role": "user", "content": (
                f"The previous tool call was rejected: {body[:300]} "
                f"Use only these exact tool names: {names}. "
                "Return one valid tool call or the final plain-text summary.")})
            continue
        retryable = resp.status_code == 429 or 500 <= resp.status_code < 600
        if retryable and attempt < 3:
            time.sleep(_retry_delay(resp.headers, attempt))
            continue
        if resp.status_code >= 400:
            raise requests.HTTPError(
                f"HTTP {resp.status_code}: {body[:500]}", response=resp)
        data = resp.json()
        return data["choices"][0]["message"]
    raise RuntimeError("model request retries exhausted")


def call_tool(name: str, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
    fn = ALL_TOOLS.get(name)
    if fn is None:
        return ToolResult(name=name, command="", status="error",
                          started_utc="", duration_s=0.0,
                          summary=f"tool {name!r} is not in the stage registry")
    try:
        return fn(ctx, **args)
    except ValueError as exc:                       # scope guardrail
        return ToolResult(name=name, command=f"{name} {args}", status="error",
                          started_utc="", duration_s=0.0,
                          summary=f"SCOPE REFUSED: {exc}")
    except TypeError as exc:
        return ToolResult(name=name, command=f"{name} {args}", status="error",
                          started_utc="", duration_s=0.0,
                          summary=f"bad parameters: {exc}")


def _descriptors(stage: str) -> list[tuple[str, dict[str, Any]]]:
    names = STAGE_TOOLS.get(stage, [])
    return [(n, ALL_SCHEMAS[n]) for n in names if n in ALL_SCHEMAS]


class StageRunner:
    """Drives one stage: model tool-call loop with optional strict failure."""

    def __init__(
        self,
        ctx: ToolContext,
        base_url: str,
        model: str,
        *,
        driver_label: str = "",
        strict: bool | None = None,
    ) -> None:
        self.ctx = ctx
        self.base_url = base_url
        self.model = model
        self.steps: list[ToolResult] = []
        self.driver = driver_label
        self.llm_alive = False
        self.fallback_plan: list[tuple[str, dict[str, Any]]] = []
        self.extra_tools: dict[str, Callable[..., ToolResult]] = {}
        self.extra_schemas: dict[str, dict[str, Any]] = {}
        self.requirements: list[Requirement] = []
        self.strict = config.VAPT_STRICT_MODEL if strict is None else strict
        self.seen_calls: set[str] = set()

    def bind_tools(self, tools: dict[str, Callable[..., ToolResult]],
                   schemas: dict[str, dict[str, Any]]) -> None:
        """Stage-local tools (retrieval/ranking) that are not global binaries."""
        self.extra_tools.update(tools)
        self.extra_schemas.update(schemas)

    def _descriptors(self, stage: str) -> list[tuple[str, dict[str, Any]]]:
        descriptors = _descriptors(stage)
        known = {name for name, _ in descriptors}
        descriptors += [(name, spec) for name, spec in self.extra_schemas.items()
                        if name not in known]
        return descriptors

    def _schema_for(self, name: str) -> dict[str, Any] | None:
        return self.extra_schemas.get(name) or ALL_SCHEMAS.get(name)

    def _call_tool(self, name: str, args: dict[str, Any]) -> ToolResult:
        spec = self._schema_for(name)
        if spec is not None:
            errors = validate_tool_args(name, args, spec)
            if errors:
                return ToolResult(
                    name=name, command=f"{name} {args}", status="error",
                    started_utc="", duration_s=0.0,
                    summary=f"invalid arguments for {name}: " + "; ".join(errors[:5]))
        fn = self.extra_tools.get(name)
        if fn is None:
            return call_tool(name, args, self.ctx)
        try:
            return fn(self.ctx, **args)
        except ValueError as exc:
            return ToolResult(name=name, command=f"{name} {args}", status="error",
                              started_utc="", duration_s=0.0,
                              summary=f"SCOPE REFUSED: {exc}")
        except TypeError as exc:
            return ToolResult(name=name, command=f"{name} {args}", status="error",
                              started_utc="", duration_s=0.0,
                              summary=f"bad parameters: {exc}")

    def _missing_requirements(self) -> list[str]:
        missing: list[str] = []
        for description, predicate in self.requirements:
            try:
                if not predicate(self.steps):
                    missing.append(description)
            except Exception:                       # noqa: BLE001 — contract guard
                missing.append(description)
        return missing

    @staticmethod
    def _error_result(name: str, summary: str) -> ToolResult:
        return ToolResult(name=name or "invalid_tool", command=name,
                          status="error", started_utc="", duration_s=0.0,
                          summary=summary)

    @staticmethod
    def _evidence_id(result: ToolResult, args: dict[str, Any]) -> str:
        raw = json.dumps({
            "tool": result.name,
            "args": args,
            "started": result.started_utc,
            "command": result.command,
        }, sort_keys=True, default=str)
        return "ev-" + hashlib.sha256(raw.encode()).hexdigest()[:20]

    def _emit_result(self, result: ToolResult, emit: Emitter,
                     args: dict[str, Any] | None = None) -> None:
        if not result.evidence_id:
            result.evidence_id = self._evidence_id(result, args or {})
        emit("tool_result", {"tool": result.name, "status": result.status,
                             "summary": result.summary,
                             "findings": result.findings,
                             "evidence": result.to_evidence(args or {})})
        emit("log", {"line": f"[{result.name}] {result.summary}"})

    def _parse_call(self, call: dict[str, Any]) -> tuple[str, dict[str, Any], str | None]:
        fn = call.get("function") or {}
        name = fn.get("name") or ""
        args_raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(args_raw) if isinstance(args_raw, str) else args_raw
        except json.JSONDecodeError as exc:
            return name, {}, f"invalid JSON arguments: {exc.msg}"
        if not isinstance(args, dict):
            return name, {}, "tool arguments must be a JSON object"
        return name, args, None

    # -- driver selection ----------------------------------------------------
    def drive(self, stage: str, task_prompt: str, system_prompt: str,
              fallback_plan: list[tuple[str, dict[str, Any]]],
              emit: Emitter,
              requirements: list[Requirement] | None = None,
              ) -> tuple[str, list[ToolResult], str]:
        """Returns (summary, tool_results, driver string)."""
        self.fallback_plan = fallback_plan
        self.requirements = requirements or []
        descriptors = self._descriptors(stage)
        try:
            probe = llm_chat([{"role": "user", "content": "reply with the single word: ok"}],
                             None, self.base_url, self.model, timeout=8)
            self.llm_alive = bool(probe.get("content"))
        except (requests.RequestException, RuntimeError):
            self.llm_alive = False
        if not self.llm_alive:
            if self.strict:
                raise RuntimeError(
                    "configured model is unreachable and VAPT_STRICT_MODEL is enabled")
            self.driver = self.driver or "fallback-deterministic"
            emit("log", {"line": f"model unreachable — running the documented "
                                 f"deterministic tool plan ({self.driver})"})
            return self._run_fallback(fallback_plan, stage, emit)
        return self._run_loop(stage, system_prompt, task_prompt,
                              descriptors, fallback_plan, emit)

    def _fallback_summary(self, stage: str) -> str:
        lines = [r.summary.strip() for r in self.steps if r.summary]
        if not lines:
            return f"{stage}: deterministic fallback plan produced no tool results."
        text = f"{stage}: deterministic fallback plan executed {len(self.steps)} " \
               f"tool call(s). " + "; ".join(lines[:8])
        return text[:1800]

    def _run_fallback(self, plan: list[tuple[str, dict[str, Any]]], stage: str,
                      emit: Emitter) -> tuple[str, list[ToolResult], str]:
        executed: set[str] = set()
        for name, args in plan:
            if len(self.steps) >= MAX_CALLS_PER_STAGE:
                break
            canonical = json.dumps(args, sort_keys=True, default=str)
            key = f"{name}:{canonical}"
            if key in executed or key in self.seen_calls:
                continue
            executed.add(key)
            self.seen_calls.add(key)
            emit("tool_call", {"tool": name, "args": args, "driver": self.driver})
            result = self._call_tool(name, args)
            self.steps.append(result)
            self._emit_result(result, emit, args)
        return self._fallback_summary(stage), self.steps, self.driver

    def _finalize(self, messages: list[dict[str, Any]], stage: str,
                  fallback_plan: list[tuple[str, dict[str, Any]]],
                  emit: Emitter) -> tuple[str, list[ToolResult], str]:
        messages.append({"role": "user", "content": (
            "Tool budget exhausted. Do not call more tools. Produce the final "
            "stage summary now from the results already returned.")})
        try:
            msg = llm_chat(messages, None, self.base_url, self.model,
                           timeout=LLM_CALL_TIMEOUT)
        except requests.RequestException as exc:
            if self.strict:
                raise RuntimeError(f"model failed during final synthesis: {exc}") from exc
            emit("log", {"line": f"model failed during final synthesis ({exc}) — "
                                 "switching to fallback plan"})
            return self._run_fallback(fallback_plan, stage, emit)
        missing = self._missing_requirements()
        if missing:
            if self.strict:
                raise RuntimeError("stage contract incomplete at budget exhaustion: "
                                   + "; ".join(missing))
            emit("log", {"line": "stage contract incomplete at budget exhaustion "
                                 "(non-strict mode): " + "; ".join(missing)})
            return self._run_fallback(fallback_plan, stage, emit)
        return ((msg.get("content") or "").strip(), self.steps, self.driver)

    def _run_loop(self, stage: str, system_prompt: str, task_prompt: str,
                  descriptors: list[tuple[str, dict[str, Any]]],
                  fallback_plan: list[tuple[str, dict[str, Any]]],
                  emit: Emitter) -> tuple[str, list[ToolResult], str]:
        self.driver = self.driver or f"llm:{self.model}"
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": task_prompt},
        ]
        contract_prompts = 0
        for _ in range(MAX_LLM_STEPS):
            if len(self.steps) >= MAX_CALLS_PER_STAGE:
                return self._finalize(messages, stage, fallback_plan, emit)
            try:
                msg = llm_chat(messages, descriptors, self.base_url, self.model,
                               timeout=LLM_CALL_TIMEOUT)
            except (requests.RequestException, RuntimeError) as exc:
                detail = str(exc)[:300]
                if self.strict:
                    raise RuntimeError(
                        f"model call failed mid-loop in strict mode: {detail}") from exc
                emit("log", {"line": f"model call failed mid-loop "
                                     f"({type(exc).__name__}: {detail}) — switching "
                                     f"to fallback plan"})
                return self._run_fallback(fallback_plan, stage, emit)
            calls = msg.get("tool_calls") or []
            if not calls:
                content = (msg.get("content") or "").strip()
                missing = self._missing_requirements()
                if missing and contract_prompts < 2:
                    contract_prompts += 1
                    emit("log", {"line": "stage contract incomplete: "
                                         + "; ".join(missing)})
                    messages.append({"role": "user", "content": (
                        "The stage is not complete yet. Missing required coverage: "
                        + "; ".join(missing)
                        + ". Call the appropriate remaining tools now; do not "
                          "fabricate their results. Finish only after those calls "
                          "have returned.")})
                    continue
                if missing and self.strict:
                    raise RuntimeError("stage contract incomplete: "
                                       + "; ".join(missing))
                if missing:
                    emit("log", {"line": "stage contract incomplete (non-strict "
                                         "mode): " + "; ".join(missing)})
                    return self._run_fallback(fallback_plan, stage, emit)
                return (content, self.steps, self.driver)
            for idx, call in enumerate(calls):
                call["id"] = str(call.get("id") or f"call_{len(messages)}_{idx}")
            messages.append({"role": "assistant", "content": msg.get("content") or "",
                             "tool_calls": calls})
            allowed = {n for n, _ in descriptors}
            for call in calls:
                call_id = call["id"]
                name, args, parse_error = self._parse_call(call)
                if parse_error:
                    result = self._error_result(name, parse_error)
                elif name not in allowed:
                    result = self._error_result(
                        name, "tool not available to this stage")
                elif len(self.steps) >= MAX_CALLS_PER_STAGE:
                    result = self._error_result(
                        name, "tool budget exhausted; produce the stage summary")
                else:
                    canonical = json.dumps(args, sort_keys=True, default=str)
                    key = f"{name}:{canonical}"
                    if key in self.seen_calls:
                        result = self._error_result(
                            name, "identical call already executed; use the previous "
                                  "result, choose different arguments, or summarize")
                    else:
                        self.seen_calls.add(key)
                        emit("tool_call", {"tool": name, "args": args,
                                           "driver": self.driver})
                        result = self._call_tool(name, args)
                if result.status == "error" and ("invalid arguments" in result.summary
                                                 or "required" in result.summary):
                    emit("log", {"line": f"[{name}] {result.summary}"})
                self.steps.append(result)
                self._emit_result(result, emit, args)
                messages.append({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": name,
                    "content": json.dumps(_compact_for_llm(result)),
                })
            if len(self.steps) >= MAX_CALLS_PER_STAGE:
                return self._finalize(messages, stage, fallback_plan, emit)
        return self._finalize(messages, stage, fallback_plan, emit)
