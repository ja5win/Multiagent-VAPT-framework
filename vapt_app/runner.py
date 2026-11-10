"""LLM tool-calling agent loop that powers each pipeline stage.

One loop for all five agents:
    system prompt + stage tools (JSON schema) -> Ollama (OpenAI-compatible
    /v1/chat/completions) -> model returns a tool call or the stage summary ->
    wrapper executes through the safety rails -> result goes back into the
    conversation -> repeat (bounded).

When the local model is unreachable, the **deterministic fallback plan** for
the stage runs instead and the run is honestly labelled
``driver=fallback-deterministic`` in the state and the report. Nothing is
faked: the same real tools with the same scope guard produce the same
artifacts."""

from __future__ import annotations

import json
import os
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

MAX_LLM_STEPS = 10
MAX_CALLS_PER_STAGE = 14
LLM_CALL_TIMEOUT = 240.0     # CPU-served local models can be slow mid-loop

Emitter = Callable[[str, dict[str, Any]], None]


def _compact_for_llm(result: ToolResult) -> dict[str, Any]:
    """LLM-loop payload: summaries + trimmed findings, no raw stdout."""
    findings = []
    for f in result.findings[:10]:
        row = {k: v for k, v in f.items() if k in (
            "type", "host", "port", "title", "detail", "severity", "cve",
            "cvss_hint", "summary", "status_code", "server", "header",
            "technologies", "evidence", "issue", "path", "param", "signature")}
        for k, v in row.items():
            row[k] = str(v)[:200]
        findings.append(row)
    return {
        "tool": result.name,
        "status": result.status,
        "summary": result.summary,
        "findings_summary": findings,
        "note": ("full stdout kept in the session artifact; not included here "
                 "to keep the conversation small"),
    }


def llm_chat(messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None,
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
        payload["tools"] = [
            {"type": "function",
             "function": {"name": name, "description": spec["description"],
                          "parameters": spec["parameters"]}}
            for name, spec in tools
        ]
    resp = requests.post(f"{base_url.rstrip('/')}/chat/completions",
                         json=payload, timeout=timeout, headers=_auth_headers())
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]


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
    """Drives one stage: LLM tool-call loop with deterministic fallback."""

    def __init__(
        self,
        ctx: ToolContext,
        base_url: str,
        model: str,
        *,
        driver_label: str = "",
    ) -> None:
        self.ctx = ctx
        self.base_url = base_url
        self.model = model
        self.steps: list[ToolResult] = []
        self.driver = driver_label
        self.llm_alive = False
        self.fallback_plan: list[tuple[str, dict[str, Any]]] = []

    # -- driver selection ----------------------------------------------------
    def drive(self, stage: str, task_prompt: str, system_prompt: str,
              fallback_plan: list[tuple[str, dict[str, Any]]],
              emit: Emitter) -> tuple[str, list[ToolResult], str]:
        """Returns (summary, tool_results, driver string)."""
        self.fallback_plan = fallback_plan
        descriptors = _descriptors(stage)
        try:
            probe = llm_chat([{"role": "user", "content": "reply with the single word: ok"}],
                             None, self.base_url, self.model, timeout=8)
            self.llm_alive = bool(probe.get("content"))
        except requests.RequestException:
            self.llm_alive = False
        if not self.llm_alive:
            self.driver = self.driver or "fallback-deterministic"
            emit("log", {"line": f"local model unreachable — running the documented "
                                 f"deterministic tool plan ({self.driver})"})
            return self._run_fallback(fallback_plan, stage, emit)
        return self._run_loop(stage, system_prompt, task_prompt,
                              descriptors, fallback_plan, emit)

    def _run_fallback(self, plan: list[tuple[str, dict[str, Any]]], stage: str,
                      emit: Emitter) -> tuple[str, list[ToolResult], str]:
        seen = {r.name for r in self.steps}     # never re-run what already ran
        for name, args in plan:
            if len(self.steps) >= MAX_CALLS_PER_STAGE:
                break
            if name in seen:
                continue
            emit("tool_call", {"tool": name, "args": args, "driver": self.driver})
            result = call_tool(name, args, self.ctx)
            self.steps.append(result)
            emit("tool_result", {"tool": name, "status": result.status,
                                 "summary": result.summary,
                                 "findings": result.findings})
            emit("log", {"line": f"[{name}] {result.summary}"})
        return "", self.steps, self.driver

    def _run_loop(self, stage: str, system_prompt: str, task_prompt: str,
                  descriptors: list[tuple[str, dict[str, Any]]],
                  fallback_plan: list[tuple[str, dict[str, Any]]],
                  emit: Emitter) -> tuple[str, list[ToolResult], str]:
        self.driver = self.driver or f"llm:{self.model}"
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": task_prompt},
        ]
        for _ in range(MAX_LLM_STEPS):
            if len(self.steps) >= MAX_CALLS_PER_STAGE:
                messages.append({"role": "user", "content":
                                 "Tool budget exhausted. Produce the stage summary now."})
            try:
                msg = llm_chat(messages, descriptors, self.base_url, self.model,
                               timeout=LLM_CALL_TIMEOUT)
            except requests.RequestException as exc:
                emit("log", {"line": f"model call failed mid-loop "
                                     f"({type(exc).__name__}) — switching to fallback plan"})
                return self._run_fallback(fallback_plan, stage, emit)
            calls = msg.get("tool_calls") or []
            if not calls:
                content = (msg.get("content") or "").strip()
                return (content, self.steps, self.driver)
            messages.append({"role": "assistant", "content": msg.get("content") or "",
                             "tool_calls": calls})
            for call in calls:
                fn = call.get("function") or {}
                name = fn.get("name") or ""
                try:
                    args_raw = fn.get("arguments") or "{}"
                    if isinstance(args_raw, str):
                        args = json.loads(args_raw)
                    else:
                        args = args_raw
                    if not isinstance(args, dict):
                        args = {}
                except json.JSONDecodeError:
                    args = {}
                allowed = {n for n, _ in descriptors}
                if name not in allowed:
                    emit("tool_result", {"tool": name, "status": "error",
                                         "summary": "tool not available to this stage",
                                         "findings": []})
                    messages.append({"role": "tool", "name": name,
                                     "content": "ERROR: tool not available to this stage"})
                    continue
                emit("tool_call", {"tool": name, "args": args, "driver": self.driver})
                result = call_tool(name, args, self.ctx)
                self.steps.append(result)
                emit("tool_result", {"tool": name, "status": result.status,
                                     "summary": result.summary,
                                     "findings": result.findings})
                emit("log", {"line": f"[{name}] {result.summary}"})
                messages.append({
                    "role": "tool",
                    "name": name,
                    # Compact feed: raw stdout can be thousands of tokens
                    # (nmap fingerprints) that a small CPU-served model would
                    # spend minutes digesting. The structured summary +
                    # trimmed findings carry the decision-relevant signal;
                    # the full stdout stays in the artifact / UI stream.
                    "content": json.dumps(_compact_for_llm(result)),
                })
        return ("", self.steps, self.driver)

