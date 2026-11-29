"""Recon Agent — context-driven reconnaissance on top of the org RAG.

This is the first Phase 2 agent. It closes the agent loop:

    1. ASK the organizational RAG what it already knows about a target
       (retrieve_org_context with source_type=asset/topology/policy filters).
    2. PLAN probes from that context (which ports matter for this OS/role,
       which paths the topology says are plausible).
    3. SAFELY PROBE live targets — network-safe by design:
         - private-RFC1918 targets only (hard guard, override is explicit),
         - TCP connect() checks with short timeouts (no SYN stealth, no scans
           of arbitrary ranges, no payload injection),
         - optional DNS lookups, disabled by default.
    4. RECORD every finding as a structured, timestamped record.
    5. PUBLISH findings back into the organizational RAG: a markdown intel
       document is written to data/intel/ with a sidecar .meta.json
       (source_type="intel"), then indexed so the next agent iteration (or the
       next recon run) retrieves its own prior findings — organizational
       memory that compounds.

Safety/ethics: probing infrastructure you do not own is illegal in most
jurisdictions. This agent is built for the research testbed (the sample
inventory IPs) and lab environments. Guardrails are documented and deliberate.

Planned next (documented in README "To implement"):
    - service-version fingerprinting from banners,
    - topology-aware probe planning (firewall-rule reasoning via RAG),
    - differential recon (diff findings vs. last run),
    - exploitation-planning agent consuming recon intel.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from org_rag_phase1.config import CONTEXT_TOP_K, INTEL_DIR, RECON_DEFAULT_TARGETS
from org_rag_phase1.src.index import index_chunks
from org_rag_phase1.src.retrieve import retrieve_org_context
from org_rag_phase1.src.scope import check_scope

logger = logging.getLogger(__name__)

# Ports probed by default, chosen for a VAPT testbed, not a broad scan.
DEFAULT_PORTS = (22, 80, 443, 3389, 8443)

# Candidate port universe: every port the planner may ever plan and the probe
# budget the auditor enforces. Hint-driven planning *reorders and adds* ports
# from this set (e.g. tcp/1433 for a database host), so the budget is defined
# as membership here — not as "at most len(DEFAULT_PORTS)".
CANDIDATE_PORTS: tuple[int, ...] = DEFAULT_PORTS + (1433,)

# Port hints the planner reads out of retrieved organizational context, shared
# with the Evaluation Agent (Q2 re-derives hints from the same table) so the
# planner and its auditor can never drift apart. First matching keyword wins
# per entry; multiple entries may fire.
PORT_HINT_RULES: tuple[tuple[tuple[str, ...], int], ...] = (
    (("https", "443"), 443),
    (("ssh", "22"), 22),
    (("database", "sql"), 1433),   # MSSQL — the testbed HR database is Windows
    (("database", "sql"), 3389),   # RDP on the same Windows DB host
)

# Private ranges (RFC1918 + loopback + documentation ranges). Recon targets
# must resolve into one of these unless explicitly overridden.
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    )
)

# RAG queries used to build context per target — this is the agent "reading"
# the organizational knowledge base before acting. Each kind is scoped to its
# document type (asset / topology / policy) so a policy chunk that merely
# names the target cannot crowd the asset facts out of the deep fetch.
_CONTEXT_QUERIES = (
    ("asset", "What is the role, owner, operating system and criticality of asset {target}?",
     {"source_type": "asset"}),
    ("topology", "Network reachability and firewall rules for {target}?",
     {"source_type": "topology"}),
    ("policy", "Security policy requirements that apply to {target}?",
     {"source_type": "policy"}),
)


@dataclass
class Finding:
    """One structured recon observation about one target."""

    target: str
    category: str          # "port_open" | "port_closed" | "port_filtered" | "error" | "info"
    detail: str            # human-readable detail, e.g. "tcp/443 open"
    severity_hint: str     # "info" | "low" | "medium" | "high" (context-weighted later)
    timestamp: str         # ISO-8601 UTC
    extra: dict[str, Any] = field(default_factory=dict)

    def as_line(self) -> str:
        """Compact one-line rendering used in the intel markdown report."""
        extra = f" ({self.extra['note']})" if self.extra.get("note") else ""
        return f"- [{self.category}] {self.target}: {self.detail}{extra}"


def _is_private_ip(host: str) -> bool:
    """True if host is a literal private/documentation IP address."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS)


def _resolve_host(host: str) -> str | None:
    """Resolve a hostname to an IP string, or None if unresolvable."""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def check_target_allowed(target: str, *, allow_public: bool = False) -> str:
    """Guardrail: only allow lab/private targets unless explicitly overridden.

    Args:
        target: Hostname or IP literal.
        allow_public: Explicit override for public targets (off by default).

    Returns:
        The resolved IP address the probes will target.

    Raises:
        ValueError: If the target is public and not overridden, or unresolvable.
    """
    if _is_private_ip(target):
        return target
    ip = _resolve_host(target)
    if ip and _is_private_ip(ip):
        return ip
    if allow_public:
        logger.warning(
            "PUBLIC TARGET OVERRIDE enabled for %r — ensure you have written "
            "authorization before probing this host.", target,
        )
        return ip or target
    raise ValueError(
        f"Target {target!r} is not a private/lab address. This agent only "
        "probes RFC1918/documentation ranges by default; pass "
        "allow_public=True (CLI: --allow-public) only with written authorization."
    )


def probe_port(host: str, port: int, timeout: float = 1.5) -> Finding:
    """Single TCP connect() probe — the only network action this agent takes.

    Args:
        host: IP/hostname to probe.
        port: TCP port number.
        timeout: Connect timeout in seconds.

    Returns:
        A Finding with category port_open (connection succeeded) or
        port_filtered (refused/timeout/unreachable — indistinguishable here,
        which is fine for safe recon).
    """
    now = datetime.now(timezone.utc).isoformat()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return Finding(target=host, category="port_open", detail=f"tcp/{port} open",
                           severity_hint="info", timestamp=now)
    except OSError:
        return Finding(target=host, category="port_filtered", detail=f"tcp/{port} filtered/closed",
                       severity_hint="info", timestamp=now)


def _extract_role(context_results: list[dict[str, Any]], target: str, window: int = 250) -> str:
    """Extract the asset role line nearest to the target's mention in context.

    Asset inventories often chunk several assets into one chunk, so the first
    "Role:" line is not necessarily this target's role. We look for the
    "Role:" occurrence closest AFTER a mention of the target string.
    """
    best: str | None = None
    best_gap: int = 10**9
    for rec in context_results:
        text = str(rec.get("chunk_text", ""))
        start = 0
        while True:
            hit = text.find(target, start)
            if hit == -1:
                break
            role_hit = text.find("Role:", hit, hit + window)
            if role_hit != -1:
                gap = role_hit - hit
                if gap < best_gap:
                    best_gap = gap
                    best = text[role_hit + len("Role:"):].splitlines()[0].strip(" -")
            start = hit + len(target)
    return best or "unknown role"


# Denial phrasing recognized in retrieved *topology* chunks. A target is
# considered probe-dead when an organizational document denies access to it.
# The vantage cue ("internal"/"lateral") keeps positive allow-list phrasing
# ("reachable only from the HR subnet and the management VLAN") from being
# misread as a block — the agent's own vantage is internal/management VLAN.
_DENY_RE = re.compile(
    r"\b(denied|blocked|not reachable|unreachable)\b", re.IGNORECASE
)
_RULE_NAME_RE = re.compile(r"\b((?:[A-Za-z]{2,4}-\d+))\b")
_RULE_BY_RE = re.compile(r"by rule ((?:[A-Za-z]{2,4}-\d+))", re.IGNORECASE)
_VANTAGE_CUES = ("internal", "lateral", "perimeter")


def topology_dead_end(
    context_results: list[dict[str, Any]], target: str
) -> dict[str, Any] | None:
    """Detect a firewall/topology denial for ``target`` in retrieved context.

    Scans chunks tagged ``source_type="topology"`` for lines that both mention
    the target and deny access to it from the agent's vantage family (internal
    segments). Returns the firewalled decision so the planner can skip wasted
    probes — and so the Evaluation Agent can re-derive the same decision from
    the same chunks without the planner and auditor drifting apart.

    Args:
        context_results: Retrieved chunk records (any source type; only
            topology records are inspected).
        target: IP or hostname being planned.

    Returns:
        ``{"rule", "source_file", "evidence"}`` when a denial applies, else
        ``None``.
    """
    for rec in context_results:
        if rec.get("source_type") != "topology":
            continue
        text = str(rec.get("chunk_text", ""))
        # Org documents wrap sentences across lines, so the target mention, the
        # denial verb and the vantage cue can sit on different physical lines.
        # Collapse whitespace, then treat "." / ";" as sentence boundaries.
        collapsed = " ".join(text.split())
        for segment in re.split(r"(?<=[.;])\s+", collapsed):
            if target not in segment or not _DENY_RE.search(segment):
                continue
            if not any(cue in segment.lower() for cue in _VANTAGE_CUES):
                continue
            rule = (_RULE_BY_RE.search(segment) or _RULE_NAME_RE.search(segment))
            return {
                "rule": rule.group(1) if rule else "internal firewall policy",
                "source_file": rec.get("source_file") or "unknown",
                "evidence": segment.strip(),
            }
    return None


def plan_probes(
    context_results: list[dict[str, Any]],
    ports: tuple[int, ...] = DEFAULT_PORTS,
    *,
    target: str | None = None,
) -> list[int]:
    """Choose probe ports from retrieved organizational context.

    Rule-based Phase 2 planner: the topology/policy chunks are searched for
    hints (HTTPS-only, tcp/443 mentions, DB references) via ``PORT_HINT_RULES``;
    matched ports are probed first. Falls back to DEFAULT_PORTS. An LLM-driven
    planner can replace this later without changing the agent contract.

    Topology-aware behavior: when ``target`` is given and
    ``topology_dead_end`` finds a firewall denial for it in the retrieved
    context (e.g. rule FW-006), the plan is empty — the agent does not spend
    probes on paths the organization says are closed, and instead records a
    dead-end finding (see ``run_recon``).

    Args:
        context_results: Chunks retrieved from the RAG about the target.
        ports: Candidate ports.
        target: The target being planned for; enables the dead-end check.

    Returns:
        Ordered list of ports to probe (deduplicated, ⊆ CANDIDATE_PORTS), or
        an empty list when the topology marks every path blocked.
    """
    if target is not None and topology_dead_end(context_results, target):
        return []
    text = "\n".join(str(r.get("chunk_text", "")) for r in context_results).lower()
    ordered: list[int] = []
    for keywords, port in PORT_HINT_RULES:
        if port not in ordered and any(k in text for k in keywords):
            ordered.append(port)
    for p in ports:
        if p not in ordered:
            ordered.append(p)
    return ordered


class ReconAgent:
    """RAG-driven recon agent that records and republishes its findings."""

    def __init__(
        self,
        targets: list[str] | None = None,
        intel_dir: str | Path = INTEL_DIR,
        *,
        allow_public: bool = False,
        probe_timeout: float = 1.5,
        context_enabled: bool = True,
        context_top_k: int = CONTEXT_TOP_K,
    ) -> None:
        """Configure the agent.

        Args:
            targets: IPs/hostnames to recon (defaults to config.RECON_DEFAULT_TARGETS).
            intel_dir: Where intel markdown reports are written.
            allow_public: Explicit guardrail override for public targets.
            probe_timeout: TCP connect timeout in seconds.
            context_top_k: Chunks fetched per RAG query kind before the
                target-relevance filter (deeper than the interactive default
                so the target's own asset chunk is never missed on a small
                homogeneous corpus).
            context_enabled: When False, ``gather_context`` returns empty context
                — the "context-blind" arm used by the ablation study (metrics.md
                R-metrics). Everything else is identical.
        """
        self.targets = targets or list(RECON_DEFAULT_TARGETS)
        self.intel_dir = Path(intel_dir)
        self.allow_public = allow_public
        self.probe_timeout = probe_timeout
        self.context_enabled = context_enabled
        self.context_top_k = context_top_k

    # -- Step 1: READ from the organizational RAG ---------------------------
    def gather_context(self, target: str) -> dict[str, list[dict[str, Any]]]:
        """Retrieve everything the org RAG knows about one target.

        When ``context_enabled=False`` (context-blind arm), returns empty lists
        for every query kind so the agent plans purely from defaults — exactly
        the "context-blind" condition the ablation study needs.

        Retrieval is deep-but-verified per query kind: chunks are fetched with
        a wider ``top_k`` and then filtered to records that actually mention
        the target. This keeps dense-retrieval quirks on a small homogeneous
        corpus (a sibling asset chunk outranking the target's own) from
        feeding another host's facts — or its port hints — into this target's
        plan. A kind yields no chunks when no retrieved document mentions the
        target: a documented, auditable "no org knowledge" answer, never a
        guess.

        Args:
            target: IP or hostname.

        Returns:
            Mapping query-kind ("asset" | "topology" | "policy") to retrieved
            chunk records (retrieve_org_context format).
        """
        if not self.context_enabled:
            return {kind: [] for kind, _, _ in _CONTEXT_QUERIES}
        context: dict[str, list[dict[str, Any]]] = {}
        for kind, template, filters in _CONTEXT_QUERIES:
            query = template.format(target=target)
            results = retrieve_org_context(query, filters=filters,
                                           top_k=self.context_top_k)
            hits = [rec for rec in results
                    if target in str(rec.get("chunk_text", ""))]
            context[kind] = hits
            logger.info("RAG context [%s] for %s: %d/%d chunk(s) mention the target",
                        kind, target, len(hits), len(results))
        return context

    # -- Steps 2+3: PLAN and PROBE ------------------------------------------
    def _scope_record(self, target: str, resolved: str) -> tuple[dict[str, Any], str | None]:
        """Check bug-bounty scope for ``target`` ahead of any probing.

        Returns ``(scope_verdict, detail_or_None)``. The gating contract:
            - ``no_policy``  → proceed (fall back to the RFC1918 guardrail),
            - ``in_scope``   → proceed and record the authorization as context,
            - ``out_of_scope`` → BLOCK: return an info finding, never probe.
        """
        try:
            verdict = check_scope(target)
        except ValueError as exc:
            logger.warning("Scope check failed for %s: %s", target, exc)
            return {"status": "no_policy", "records": []}, None

        sources = sorted({r.get("source_file") for r in verdict["records"] if r.get("source_file")})
        detail = "published bug-bounty scope: " + ", ".join(sources) if sources else None
        return verdict, detail

    def run_recon(self, target: str, ports: tuple[int, ...] | None = None) -> list[Finding]:
        """Plan probes from RAG context, then safely probe the target.

        Args:
            target: Private/lab IP or hostname.
            ports: Explicit ports override; otherwise planned from context.

        Returns:
            List of findings (scope record if any, context summary record, then
            per-port findings). If the target's bug-bounty scope policy marks it
            out of scope, NO probing happens — a single blocking record is
            returned instead.

        Raises:
            ValueError: If the target fails the private-address guardrail.
        """
        resolved = check_target_allowed(target, allow_public=self.allow_public)

        scope_verdict, scope_detail = self._scope_record(target, resolved)
        if scope_verdict["status"] == "out_of_scope":
            now = datetime.now(timezone.utc).isoformat()
            logger.warning("Target %s is OUT of bug-bounty scope — not probing.", target)
            return [
                Finding(
                    target=resolved,
                    category="info",
                    detail=scope_detail or f"target {target} is outside published bug-bounty scope",
                    severity_hint="high",
                    timestamp=now,
                    extra={
                        "scope_status": "out_of_scope",
                        "scope_sources": sorted(
                            {r.get("source_file") for r in scope_verdict["records"]}
                        ),
                        "probes_planned": 0,
                    },
                )
            ]

        context = self.gather_context(target)

        flat = [c for chunks in context.values() for c in chunks]
        role = _extract_role(flat, target)
        dead_end = topology_dead_end(flat, target)

        planned = tuple(plan_probes(flat, ports or DEFAULT_PORTS, target=target))
        logger.info("Probing %s (%s) on ports %s", resolved, role, planned)

        context_record = Finding(
                target=resolved,
                category="info",
                detail=f"recon context: {role}",
                severity_hint="info",
                timestamp=datetime.now(timezone.utc).isoformat(),
                extra={
                    "asset_criticality": next(
                        (c.get("asset_criticality") for c in flat
                         if c.get("source_type") == "asset"), "unknown"),
                    "business_unit": next(
                        (c.get("business_unit") for c in flat
                         if c.get("source_type") == "asset"), "unknown"),
                    "context_chunks": len(flat),
                    # Provenance for every context-derived claim above: the exact
                    # documents the RAG returned for this target. Keeps the
                    # finding auditable without re-running the retrieval, and is
                    # what the Evaluation Agent's Q1 check verifies.
                    "sources": sorted({c.get("source_file") for c in flat
                                       if c.get("source_file")}),
                },
            )

        if dead_end:
            # Topology-aware skip: no probes are spent on paths the org denies.
            # The Evaluation Agent re-derives this decision from the same
            # chunks (topology_dead_end) so the skip is auditable, not silent.
            reason = (f"all probe paths denied by {dead_end['rule']} per "
                      f"{dead_end['source_file']}")
            context_record.extra.update({
                "topology_rule": dead_end["rule"],
                "dead_end_evidence": dead_end["evidence"],
                "probes_planned": 0,
            })
            context_record.detail += f" | dead end: {reason}"
            logger.info("Skipping probing for %s: %s", target, reason)
            return [context_record]
        if scope_verdict["status"] == "in_scope":
            context_record.extra["scope_status"] = "in_scope"
            context_record.extra["scope_sources"] = sorted(
                {r.get("source_file") for r in scope_verdict["records"]}
            )
            context_record.detail += f" | in bug-bounty scope: {scope_detail or 'policy evidence'}"
        findings = [context_record]
        findings.extend(probe_port(resolved, p, timeout=self.probe_timeout) for p in planned)
        return findings

    # -- Steps 4+5: RECORD and PUBLISH back into the RAG --------------------
    def publish_findings(
        self,
        run_findings: dict[str, list[Finding]],
        *, reset_collection: bool = False, index: bool = True,
    ) -> dict[str, Any]:
        """Write the intel report, then ingest+index it into the org RAG.

        The report is written as <name>.md plus <name>.md.meta.json with
        source_type="intel" and compliance_scope="none" — exactly the format
        the Phase 1 ingestion pipeline already understands, so the findings
        become retrievable organizational knowledge for the next agent run.

        Args:
            run_findings: Mapping target -> findings from run_recon().
            reset_collection: Rebuild the whole collection (default: upsert).
            index: If False, only write the files (dry-run in tests).

        Returns:
            {"report_path", "meta_path", "chunks_indexed", "report_text"}
        """
        self.intel_dir.mkdir(parents=True, exist_ok=True)
        run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        name = f"recon_findings_{run_id}"
        report_path = self.intel_dir / f"{name}.md"
        meta_path = self.intel_dir / f"{name}.md.meta.json"

        lines = [
            f"# Recon Findings — {run_id}",
            "",
            f"Targets: {', '.join(run_findings)}",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            "",
        ]
        for target, findings in run_findings.items():
            lines.append(f"## Target {target}")
            lines.extend(f.as_line() for f in findings)
            lines.append("")

        report_text = "\n".join(lines)
        report_path.write_text(report_text, encoding="utf-8")

        meta = {
            "source_type": "intel",
            "business_unit": "unknown",
            "asset_criticality": "medium",
            "compliance_scope": "none",
            "authority_level": "informational",
            "source_file": report_path.name,
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        chunks_indexed = 0
        if index:
            from org_rag_phase1.src.ingest import ingest_all
            chunks = ingest_all(self.intel_dir)
            chunks_indexed = index_chunks(chunks, reset=reset_collection)

        logger.info("Intel report published: %s (%d chunks in index)",
                    report_path, chunks_indexed)
        return {
            "report_path": str(report_path),
            "meta_path": str(meta_path),
            "chunks_indexed": chunks_indexed,
            "report_text": report_text,
        }

    # -- Full agent loop -----------------------------------------------------
    def run(self, *, index_findings: bool = True) -> dict[str, Any]:
        """Complete recon cycle over all targets: read → plan → probe → publish.

        Args:
            index_findings: Publish + index findings into the RAG when True.

        Returns:
            {"findings": {target: [Finding, ...]}, "publish": publish_findings() result}
        """
        all_findings: dict[str, list[Finding]] = {}
        for target in self.targets:
            try:
                all_findings[target] = self.run_recon(target)
            except ValueError as exc:
                logger.error("Skipping target %s: %s", target, exc)
                all_findings[target] = [
                    Finding(target=target, category="error", detail=str(exc),
                            severity_hint="low",
                            timestamp=datetime.now(timezone.utc).isoformat())
                ]

        publish = self.publish_findings(all_findings, index=index_findings) \
            if index_findings else {"report_path": None, "chunks_indexed": 0}
        return {"findings": all_findings, "publish": publish}


def findings_to_dicts(findings: list[Finding]) -> list[dict[str, Any]]:
    """Serialize findings for JSON output (CLI/API friendly)."""
    return [asdict(f) for f in findings]
