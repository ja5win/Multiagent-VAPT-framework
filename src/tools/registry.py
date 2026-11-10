"""Tool-wide registry: name -> execution callable + LLM JSON-schema descriptor.

The agent runner keeps only the descriptors relevant to a stage in its tool
definition list, and executes calls through :func:`call_tool` — the single
choke point enforcing the safety rails (scope check, denylists,
skip-if-missing)."""

from __future__ import annotations

from typing import Any, Callable

from org_rag_phase1.src.tools.base import ToolContext, ToolResult
from org_rag_phase1.src.tools import recon_tools, scan_tools, exploit_tools

STAGE_NAMES = ["RECON", "SCANNING", "PRIORITIZE", "EXPLOIT", "REPORT"]

ALL_TOOLS: dict[str, Callable[..., ToolResult]] = {}
ALL_SCHEMAS: dict[str, dict[str, Any]] = {}

ALL_TOOLS.update(recon_tools.RECON_TOOLS)
ALL_SCHEMAS.update(recon_tools.RECON_SCHEMAS)

ALL_TOOLS.update(scan_tools.SCAN_TOOLS)
ALL_SCHEMAS.update(scan_tools.SCAN_SCHEMAS)

ALL_TOOLS.update(exploit_tools.EXPLOIT_TOOLS)
ALL_SCHEMAS.update(exploit_tools.EXPLOIT_SCHEMAS)


STAGE_TOOLS: dict[str, list[str]] = {
    "RECON": list(recon_tools.RECON_TOOLS),
    "SCANNING": list(scan_tools.SCAN_TOOLS),
    "EXPLOIT": list(exploit_tools.EXPLOIT_TOOLS),
    "PRIORITIZE": [],          # retrieval tools injected by vapt_app
    "REPORT": [],
}
