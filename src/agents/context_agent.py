"""Organizational Context Agent — Autonomous LLM-Driven Vulnerability Prioritization.

This agent acts as an autonomous intelligence layer for VAPT reporting:
  1. Gathers organizational context from the RAG layer (asset inventory, network topology, security policies).
  2. Prompts an LLM (Ollama, LM Studio, or cloud API) to reason dynamically about:
     - Reachability & Dead Ends (firewall rules, routing, segment isolation)
     - Business Criticality & Ownership (financial vs convenience services)
     - Regulatory Compliance & Remediation SLAs (PCI-DSS, GDPR, internal SLAs)
  3. Computes Context-Aware Prioritized Reports with grounded audit citations.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import requests

from org_rag_phase1.config import (
    CONTEXT_TOP_K,
    LLM_API_KEY,
    LLM_BASE_URL,
    LLM_MAX_TOKENS,
    LLM_MODEL,
    LLM_TEMPERATURE,
    LLM_TIMEOUT_SECONDS,
    PROJECT_ROOT,
)
from org_rag_phase1.src.retrieve import format_context_for_prompt, retrieve_org_context

logger = logging.getLogger(__name__)

CONTEXT_AGENT_SYSTEM_PROMPT = """You are an expert autonomous VAPT Lead and DevSecOps Security Architect.
Your role is to analyze detected vulnerabilities against an organization's internal infrastructure context retrieved from its knowledge base.

You must dynamically evaluate:
1. Reachability & Dead Ends: Check network topology, firewall rules, and subnet exposure. Is this vulnerability an unexploitable dead end (e.g., traffic blocked by firewall rules or segment isolation)?
2. Asset Role & Business Criticality: Identify the asset role, owner business unit, and whether an outage/compromise blocks revenue or critical operations.
3. Compliance & Regulatory Impact: Check if the asset is subject to PCI-DSS, GDPR, or strict remediation SLAs.
4. Context-Adjusted Risk Score (0.0 to 35.0):
   - Unexploitable dead ends must be severely discounted (score < 4.0).
   - Low-criticality internal systems with no compliance scope should have low scores (3.0 to 6.0).
   - Critical, internet-facing assets processing sensitive data (e.g. cardholder/PCI) must be elevated (score > 20.0).
5. Remediation Priority & SLA:
   - 'P1 - Immediate' (<= 30 days)
   - 'P2 - High' (<= 60 days)
   - 'P3 - Moderate' (<= 90 days)
   - 'P4 - Low / Hygiene' (<= 180 days)
6. Citations: List the exact source file names from the context that justify your conclusions.

Respond strictly with a single JSON object matching this schema:
{
  "is_dead_end": true,
  "dead_end_reason": "Detailed explanation of reachability or firewall blocking",
  "asset_role": "Identified asset role",
  "business_unit": "finance | hr | engineering | unknown",
  "asset_criticality": "high | medium | low",
  "compliance_scope": "PCI-DSS | GDPR | none",
  "context_risk_score": 29.25,
  "adjusted_priority": "P1 - Immediate | P2 - High | P3 - Moderate | P4 - Low / Hygiene",
  "remediation_sla_days": 30,
  "business_impact": "Summary of true operational and business consequences",
  "citations": ["source_file_1", "source_file_2"],
  "rationale": "Overall business and technical justification"
}"""


@dataclass
class EnrichedVulnerability:
    """A vulnerability finding enriched with organizational context."""

    id: str
    cve: str
    title: str
    target: str
    port: int
    service: str
    cvss_score: float
    raw_severity: str
    description: str

    # Organizational context fields (reasoned by LLM from RAG)
    asset_role: str = "unknown"
    business_unit: str = "unknown"
    asset_criticality: str = "unknown"
    compliance_scope: str = "none"
    exposure: str = "unknown"

    # Reachability & dead-end analysis
    is_dead_end: bool = False
    dead_end_reason: str = ""

    # Contextual scoring & remediation
    context_risk_score: float = 0.0
    adjusted_priority: str = "P4 - Low / Hygiene"
    remediation_sla_days: int = 180
    business_impact: str = "low"
    citations: list[str] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_CITATION_CATEGORY_HINTS = {
    "header": ("header", "csp", "hsts", "x-frame", "referrer", "content-security"),
    "tls": ("tls", "ssl", "cipher", "certificate", "protocol"),
    "git": ("git", "repository", "source", ".env", "secret", "credential"),
    "auth": ("auth", "login", "session", "cookie", "password"),
    "ssrf": ("ssrf", "url fetch", "provider_url", "server-side request"),
    "xss": ("xss", "script", "html", "output encoding"),
    "idor": ("idor", "object reference", "authorization", "ownership"),
}


def _citations_for_finding(finding: dict[str, Any], chunks: list[dict[str, Any]],
                           limit: int = 4) -> list[str]:
    """Select the most relevant retrieved files for one finding.

    Retrieval is deep (one context per target), so returning every source file
    makes every finding cite the same twelve documents. Rank chunks by target,
    path, issue vocabulary and source type, then keep distinct files.
    """
    target = str(finding.get("target") or "").split(":", 1)[0]
    issue_text = " ".join(str(finding.get(k) or "") for k in (
        "title", "description", "issue", "path", "header", "type", "param"))
    issue_low = issue_text.lower()
    issue_terms = {t for t in re.findall(r"[a-z0-9_.-]{4,}", issue_low)
                   if t not in {"http", "https", "this", "that", "with",
                                "from", "missing", "finding", "observed"}}
    categories: set[str] = set()
    for category, hints in _CITATION_CATEGORY_HINTS.items():
        if any(h in issue_low for h in hints):
            categories.add(category)
    scored: list[tuple[float, str]] = []
    for position, chunk in enumerate(chunks):
        source = str(chunk.get("source_file") or "unknown")
        text = str(chunk.get("chunk_text") or chunk.get("text") or "")
        low = text.lower()
        score = 0.0
        if target and target in text:
            score += 6.0
        path = str(finding.get("path") or "")
        if path and path in text:
            score += 2.0
        score += min(4.0, sum(1.0 for term in issue_terms if term in low))
        if "asset" in low and target and target in text:
            score += 2.0
        for category in categories:
            if any(hint in low for hint in _CITATION_CATEGORY_HINTS[category]):
                score += 3.0
        if score > 0:
            scored.append((score - position * 0.001, source))
    selected: list[str] = []
    for _, source in sorted(scored, key=lambda item: item[0], reverse=True):
        if source not in selected:
            selected.append(source)
        if len(selected) >= limit:
            break
    if not selected:
        for chunk in chunks:
            source = str(chunk.get("source_file") or "")
            if source and source not in selected:
                selected.append(source)
            if len(selected) >= min(2, limit):
                break
    return sorted(selected)


def _filter_citations(candidates: list[str], chunks: list[dict[str, Any]],
                      fallback: list[str]) -> list[str]:
    available = {str(c.get("source_file") or "") for c in chunks}
    selected: list[str] = []
    for value in candidates or []:
        source = str(value or "").strip()
        if source in available and source not in selected:
            selected.append(source)
    if selected:
        return selected[:4]
    # The model may cite a document the retrieval chunker did not surface;
    # preserve an explicit model citation rather than silently replacing it.
    explicit = [str(value).strip() for value in (candidates or [])
                if str(value).strip()]
    return explicit[:4] or list(fallback)


class OrgContextAgent:
    """Autonomous agent that applies organizational RAG context via an LLM reasoning engine."""

    def __init__(
        self,
        context_enabled: bool = True,
        use_llm: bool = True,
        llm_base_url: str = LLM_BASE_URL,
        llm_model: str = LLM_MODEL,
        llm_api_key: str = LLM_API_KEY,
        temperature: float = LLM_TEMPERATURE,
        max_tokens: int = LLM_MAX_TOKENS,
        timeout: float = LLM_TIMEOUT_SECONDS,
        context_top_k: int = CONTEXT_TOP_K,
        collection_name: str | None = None,
    ) -> None:
        self.context_enabled = context_enabled
        self.context_top_k = context_top_k
        self.collection_name = collection_name
        self.use_llm = use_llm
        self.llm_base_url = llm_base_url
        self.llm_model = llm_model
        self.llm_api_key = llm_api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout

    def gather_context_for_finding(self, target: str, port: int) -> dict[str, list[dict[str, Any]]]:
        """Query ChromaDB for asset, topology, and policy records relevant to the finding."""
        if not self.context_enabled:
            return {"asset": [], "topology": [], "policy": []}

        queries = [
            ("asset", f"Asset role owner operating system exposure and criticality of {target}"),
            ("topology", f"Network reachability firewall rules and segments for {target} port {port}"),
            ("policy", f"Security policy compliance encryption requirements for {target}"),
        ]

        context: dict[str, list[dict[str, Any]]] = {}
        for kind, query_str in queries:
            try:
                # Deep retrieval (CONTEXT_TOP_K) so the target's own asset
                # chunk is never missed on a small homogeneous corpus; fact
                # extraction below only reads chunks that mention the target.
                kwargs = {"filters": {"source_type": kind},
                          "top_k": self.context_top_k}
                if self.collection_name:
                    kwargs["collection_name"] = self.collection_name
                results = retrieve_org_context(query_str, **kwargs)
                context[kind] = results
            except Exception as e:
                logger.warning("RAG retrieval error for %s (%s): %s", target, kind, e)
                context[kind] = []
        return context

    def _call_llm_reasoning(
        self,
        finding: dict[str, Any],
        rag_context_block: str,
        citations: list[str],
    ) -> dict[str, Any] | None:
        """Query the configured LLM to perform autonomous contextual reasoning."""
        url = f"{self.llm_base_url.rstrip('/')}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.llm_api_key:
            headers["Authorization"] = f"Bearer {self.llm_api_key}"

        user_prompt = (
            f"Vulnerability Finding to Analyze:\n{json.dumps(finding, indent=2)}\n\n"
            f"Retrieved Organizational Context:\n{rag_context_block}\n\n"
            "Analyze the above finding against the organizational context. "
            "Determine if this finding is a dead end due to firewall/topology rules, "
            "evaluate business criticality, compliance obligations, context-adjusted risk score, "
            "and remediation SLA. Output valid JSON only."
        )

        payload = {
            "model": self.llm_model,
            "messages": [
                {"role": "system", "content": CONTEXT_AGENT_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": False,
        }

        try:
            logger.info("Querying LLM (%s at %s) for finding %s...", self.llm_model, self.llm_base_url, finding.get("id"))
            resp = requests.post(url, json=payload, headers=headers, timeout=self.timeout)
            if resp.status_code == 200:
                data = resp.json()
                msg = data["choices"][0]["message"]
                content = msg.get("content", "")
                if not content and "reasoning" in msg:
                    content = msg["reasoning"]
                parsed = self._parse_llm_json(content)
                if parsed:
                    # Ensure citations default to retrieved ones if omitted
                    if not parsed.get("citations"):
                        parsed["citations"] = citations
                    return parsed
            else:
                logger.warning("LLM API returned %d: %s", resp.status_code, resp.text[:200])
        except Exception as e:
            logger.info("LLM API call skipped/unavailable (%s). Using RAG context analyzer.", e)

        return None

    def _parse_llm_json(self, raw_text: str) -> dict[str, Any] | None:
        """Extract and parse valid JSON from LLM text output."""
        if not raw_text:
            return None

        # Strip think blocks if present
        text = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL).strip()

        # Try direct parse
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # Try markdown code block extraction
        m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                pass

        # Try finding outermost braces
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                pass

        return None

    _DENY_RE = re.compile(
        r"\b(denied|blocked|unreachable|not reachable|not from)\b", re.I)
    _PORT_SPEC_RE = re.compile(
        r"(?:tcp/|:)(\d{1,5})(?:\s*-\s*(\d{1,5}))?|\bport\s+(\d{1,5})\b",
        re.I)
    _ALL_TRAFFIC_RE = re.compile(
        r"\b(?:any|all)\b[^.;]{0,80}\b(?:traffic|ports?|access)\b", re.I)
    _TRAFFIC_RE = re.compile(r"\btraffic\b", re.I)
    _DENY_ORIGIN_TOKENS = (
        "dmz", "load balancer", "proxy", "management", "mgmt", "vpn", "vlan",
        "subnet", "internal", "internet", "app tier", "admin tier", "db tier",
        "database", "cloud",
    )

    def analyze_reachability(
        self,
        finding: dict[str, Any],
        topology_chunks: list[dict[str, Any]],
    ) -> tuple[bool, str]:
        """Analyze if target/port is an unexploitable dead end according to network topology."""
        target = str(finding.get("target", ""))
        port = int(finding.get("port", 0))
        assumed_origin = str(finding.get("assumed_origin", "")).lower()
        target_lower = target.lower()

        for chunk in topology_chunks:
            c_text = chunk.get("chunk_text") or chunk.get("text") or ""
            lines = c_text.splitlines()
            for idx, line in enumerate(lines):
                if target_lower not in line.lower():
                    continue
                window = line
                if idx + 1 < len(lines) and not window.rstrip().endswith((".", ";")):
                    window += " " + lines[idx + 1]
                for clause in re.split(r";", window):
                    c_lower = clause.lower()
                    if target_lower not in c_lower:
                        continue
                    if ("reachable only" in c_lower or "only the" in c_lower
                            or "only from" in c_lower):
                        if not self._origin_allowed(c_lower, assumed_origin):
                            return (True, clause.strip())
                        continue
                    for part in re.split(r"\bonly\b|\bbut\b", c_lower):
                        if not self._DENY_RE.search(part):
                            continue
                        if not self._line_denies_port(part, port):
                            continue
                        if self._origin_matches_deny_line(part, assumed_origin):
                            return (True, clause.strip())

        return (False, "Network path is reachable based on topology policy.")

    def _line_denies_port(self, line: str, port: int) -> bool:
        if not self._DENY_RE.search(line):
            return False
        if self._port_in_line(line, port):
            return True
        if self._ALL_TRAFFIC_RE.search(line):
            return True
        if not self._PORT_SPEC_RE.search(line):
            if "not from" in line or self._TRAFFIC_RE.search(line):
                return True
        return False

    def _port_in_line(self, line: str, port: int) -> bool:
        for match in self._PORT_SPEC_RE.finditer(line):
            start = match.group(1) or match.group(3)
            end = match.group(2) or start
            if start and end and int(start) <= port <= int(end):
                return True
        return False

    def _origin_matches_deny_line(self, line: str, assumed_origin: str) -> bool:
        origin = (assumed_origin or "").lower()
        if not origin:
            return False
        origin_tokens = {tok for tok in self._DENY_ORIGIN_TOKENS if tok in origin}
        line_tokens = {tok for tok in self._DENY_ORIGIN_TOKENS if tok in line}
        return bool(origin_tokens and line_tokens and origin_tokens & line_tokens)

    _ORIGIN_TOKENS = (
        "dmz", "load balancer", "proxy", "management", "mgmt", "vpn", "vlan",
        "subnet", "internal", "internet",
    )

    def _origin_allowed(self, allow_line_lower: str, assumed_origin: str) -> bool:
        """True when the finding's assumed origin appears in the line's allow-list.

        ``allow_line_lower`` is a topology line phrased like "reachable only
        from the HR subnet and the management VLAN" — it enumerates the
        origins that ARE allowed. The finding is a dead end only when none of
        its origin tokens (DMZ, management VLAN, ...) appear in that list.
        """
        start = allow_line_lower.find("only")
        window = allow_line_lower[start:] if start != -1 else allow_line_lower
        window = window.split(".", 1)[0].split(";", 1)[0]
        origin = (assumed_origin or "").lower()
        return any(tok in window and tok in origin for tok in self._ORIGIN_TOKENS)

    def calculate_risk_score(
        self,
        cvss: float,
        criticality: str,
        compliance: str,
        exposure: str,
        is_dead_end: bool,
    ) -> float:
        """Calculate context-adjusted risk score."""
        w_crit = {"high": 2.0, "medium": 1.2, "low": 0.5}.get(criticality.lower(), 1.0)
        m_comp = {"PCI-DSS": 1.5, "GDPR": 1.3}.get(compliance, 1.0)
        m_exp = {"dmz": 1.3, "internal": 0.8}.get(exposure.lower(), 1.0)
        m_reach = 0.1 if is_dead_end else 1.0
        return round(cvss * w_crit * m_comp * m_exp * m_reach, 2)

    def _fallback_context_analyzer(
        self,
        finding: dict[str, Any],
        asset_chunks: list[dict[str, Any]],
        topology_chunks: list[dict[str, Any]],
        policy_chunks: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Dynamic text-based context analysis fallback when LLM is offline.
        
        Extracts facts purely from retrieved chunk text (without hardcoding specific target IPs).
        """
        target = str(finding.get("target", ""))
        port = int(finding.get("port", 0))
        cvss = float(finding.get("cvss_score", 0.0))

        # 1. Reachability & Dead-End Analysis from Topology text
        is_dead_end, dead_end_reason = self.analyze_reachability(finding, topology_chunks)

        # 2. Asset properties extraction from Asset chunks
        meta = {
            "role": "unknown",
            "business_unit": "unknown",
            "criticality": "unknown",
            "compliance_scope": "none",
            "exposure": "internal",
        }

        for chunk in asset_chunks:
            text = chunk.get("chunk_text") or chunk.get("text") or ""
            target_idx = text.find(target)
            if target_idx != -1:
                subtext = text[target_idx:]
                next_asset = subtext.find("ASSET ", len(target))
                section = subtext[:next_asset] if next_asset != -1 else subtext

                for line in section.splitlines():
                    lower = line.lower()
                    if "role:" in lower and meta["role"] == "unknown":
                        meta["role"] = line.split(":", 1)[1].strip()
                    elif "business unit:" in lower and meta["business_unit"] == "unknown":
                        meta["business_unit"] = line.split(":", 1)[1].strip().lower()
                    elif "criticality:" in lower and meta["criticality"] == "unknown":
                        crit_part = line.split(":", 1)[1].strip().lower()
                        if "high" in crit_part:
                            meta["criticality"] = "high"
                        elif "medium" in crit_part:
                            meta["criticality"] = "medium"
                        elif "low" in crit_part:
                            meta["criticality"] = "low"
                    elif "exposure:" in lower:
                        exp_part = line.split(":", 1)[1].strip().lower()
                        if "internet" in exp_part or "dmz" in exp_part:
                            meta["exposure"] = "dmz"
                        elif "internal" in exp_part:
                            meta["exposure"] = "internal"

                section_lower = section.lower()
                if "pci" in section_lower:
                    meta["compliance_scope"] = "PCI-DSS"
                elif "gdpr" in section_lower:
                    meta["compliance_scope"] = "GDPR"

                # Uploaded company documents carry the classifier's structured
                # metadata; use it when the prose itself has no labelled fields.
                if meta["criticality"] == "unknown":
                    crit_meta = str(chunk.get("asset_criticality") or "").lower()
                    if crit_meta in ("high", "medium", "low"):
                        meta["criticality"] = crit_meta
                if meta["business_unit"] == "unknown":
                    unit_meta = str(chunk.get("business_unit") or "").lower()
                    if unit_meta not in ("", "unknown", "none"):
                        meta["business_unit"] = unit_meta
                if meta["compliance_scope"] == "none":
                    scope_meta = str(chunk.get("compliance_scope") or "").lower()
                    if "pci" in scope_meta:
                        meta["compliance_scope"] = "PCI-DSS"
                    elif "gdpr" in scope_meta:
                        meta["compliance_scope"] = "GDPR"

        # Check policy chunks mentioning target
        for chunk in policy_chunks:
            chunk_txt = (chunk.get("chunk_text") or chunk.get("text") or "").lower()
            if target in chunk_txt:
                if "pci" in chunk_txt:
                    meta["compliance_scope"] = "PCI-DSS"
                elif "gdpr" in chunk_txt:
                    meta["compliance_scope"] = "GDPR"

        # 3. Contextual Risk Score
        w_crit = {"high": 2.0, "medium": 1.2, "low": 0.5}.get(meta["criticality"], 1.0)
        m_comp = {"PCI-DSS": 1.5, "GDPR": 1.3}.get(meta["compliance_scope"], 1.0)
        m_exp = {"dmz": 1.3, "internal": 0.8}.get(meta["exposure"], 1.0)
        m_reach = 0.1 if is_dead_end else 1.0

        risk_score = round(cvss * w_crit * m_comp * m_exp * m_reach, 2)

        # 4. Priority & SLA. Use both severity and context risk so PCI scope
        # does not label low/informational findings as immediate.
        severity = str(finding.get("severity", "")).upper()
        is_critical = severity == "CRITICAL"
        is_high = severity in {"CRITICAL", "HIGH"}
        pci = meta["compliance_scope"] == "PCI-DSS"

        if is_dead_end:
            priority, sla_days = ("P4 - Low / Hygiene", 180)
            impact = "none (unreachable attack path)"
        elif is_critical and (pci or risk_score >= 20.0):
            priority, sla_days = ("P1 - Immediate", 30)
            impact = "critical (revenue & regulatory stoppage)"
        elif is_high and (pci or risk_score >= 8.0):
            priority, sla_days = ("P2 - High", 60)
            impact = "high (regulatory data privacy fine risk)"
        elif risk_score >= 3.0:
            priority, sla_days = ("P3 - Moderate", 90)
            impact = "low (convenience service / minimal operational impact)"
        else:
            priority, sla_days = ("P4 - Low / Hygiene", 180)
            impact = "negligible"

        return {
            "is_dead_end": is_dead_end,
            "dead_end_reason": dead_end_reason,
            "asset_role": meta["role"],
            "business_unit": meta["business_unit"],
            "asset_criticality": meta["criticality"],
            "compliance_scope": meta["compliance_scope"],
            "exposure": meta["exposure"],
            "context_risk_score": risk_score,
            "adjusted_priority": priority,
            "remediation_sla_days": sla_days,
            "business_impact": impact,
            "rationale": "Evaluated from retrieved organizational documents.",
        }

    def enrich_finding(self, raw_finding: dict[str, Any]) -> EnrichedVulnerability:
        """Process one raw vulnerability finding through the autonomous context layer."""
        target = str(raw_finding["target"])
        port = int(raw_finding["port"])
        cvss = float(raw_finding["cvss_score"])

        # 1. RAG Context Retrieval
        rag_context = self.gather_context_for_finding(target, port)
        asset_chunks = rag_context.get("asset", [])
        topo_chunks = rag_context.get("topology", [])
        policy_chunks = rag_context.get("policy", [])
        all_chunks = asset_chunks + topo_chunks + policy_chunks

        # Collect per-finding citations instead of repeating every retrieved file.
        citations = _citations_for_finding(raw_finding, all_chunks)

        rag_context_block = format_context_for_prompt(all_chunks)

        # 2. Autonomous LLM Reasoning
        llm_result = None
        if self.context_enabled and self.use_llm:
            llm_result = self._call_llm_reasoning(raw_finding, rag_context_block, citations)

        # If LLM response succeeded, use it directly; otherwise fallback to dynamic context analyzer
        if llm_result:
            return EnrichedVulnerability(
                id=raw_finding["id"],
                cve=raw_finding["cve"],
                title=raw_finding["title"],
                target=target,
                port=port,
                service=raw_finding["service"],
                cvss_score=cvss,
                raw_severity=raw_finding.get("severity", "UNKNOWN"),
                description=raw_finding.get("description", ""),
                asset_role=llm_result.get("asset_role", "unknown"),
                business_unit=llm_result.get("business_unit", "unknown"),
                asset_criticality=llm_result.get("asset_criticality", "unknown"),
                compliance_scope=llm_result.get("compliance_scope", "none"),
                exposure=llm_result.get("exposure", "unknown"),
                is_dead_end=bool(llm_result.get("is_dead_end", False)),
                dead_end_reason=llm_result.get("dead_end_reason", ""),
                context_risk_score=float(llm_result.get("context_risk_score", cvss)),
                adjusted_priority=llm_result.get("adjusted_priority", "P4 - Low / Hygiene"),
                remediation_sla_days=int(llm_result.get("remediation_sla_days", 180)),
                business_impact=llm_result.get("business_impact", "low"),
                citations=_filter_citations(
                    llm_result.get("citations") or [], all_chunks, citations),
                rationale=llm_result.get("rationale", ""),
            )

        # Fallback dynamic context analyzer
        analyzed = self._fallback_context_analyzer(raw_finding, asset_chunks, topo_chunks, policy_chunks)

        return EnrichedVulnerability(
            id=raw_finding["id"],
            cve=raw_finding["cve"],
            title=raw_finding["title"],
            target=target,
            port=port,
            service=raw_finding["service"],
            cvss_score=cvss,
            raw_severity=raw_finding.get("severity", "UNKNOWN"),
            description=raw_finding.get("description", ""),
            asset_role=analyzed["asset_role"],
            business_unit=analyzed["business_unit"],
            asset_criticality=analyzed["asset_criticality"],
            compliance_scope=analyzed["compliance_scope"],
            exposure=analyzed["exposure"],
            is_dead_end=analyzed["is_dead_end"],
            dead_end_reason=analyzed["dead_end_reason"],
            context_risk_score=analyzed["context_risk_score"],
            adjusted_priority=analyzed["adjusted_priority"],
            remediation_sla_days=analyzed["remediation_sla_days"],
            business_impact=analyzed["business_impact"],
            citations=citations,
            rationale=analyzed["rationale"],
        )

    def process_findings(
        self, raw_findings: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[EnrichedVulnerability]]:
        """Generate both Context-Blind (CVSS-sorted) and Context-Aware prioritized lists.

        Returns:
            (blind_report_list, aware_report_list)
        """
        # Context-Blind baseline: ordered strictly by raw CVSS score descending
        blind_sorted = sorted(
            raw_findings,
            key=lambda x: (x.get("cvss_score", 0.0), x.get("id", "")),
            reverse=True,
        )

        # Context-Aware: enrich each finding through LLM/RAG, then sort by context_risk_score descending
        enriched = [self.enrich_finding(f) for f in raw_findings]
        aware_sorted = sorted(
            enriched,
            key=lambda x: (x.context_risk_score, -x.remediation_sla_days),
            reverse=True,
        )

        return blind_sorted, aware_sorted

    def generate_markdown_reports(
        self,
        blind_findings: list[dict[str, Any]],
        aware_findings: list[EnrichedVulnerability],
    ) -> tuple[str, str]:
        """Generate formatted Markdown reports for Context-Blind and Context-Aware arms."""
        # --- Context-Blind Markdown ---
        blind_md = [
            "# Vulnerability Assessment Report (Baseline: Context-Blind)",
            "",
            "**Methodology**: Prioritized strictly by standard CVSS v3.1 base score without organizational knowledge.",
            "",
            "| Rank | Vuln ID | CVE | Target | Port | CVSS | Severity | Title |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for idx, f in enumerate(blind_findings, 1):
            blind_md.append(
                f"| {idx} | {f['id']} | {f['cve']} | `{f['target']}` | {f['port']} | **{f['cvss_score']}** | {f['severity']} | {f['title']} |"
            )
        blind_md.append("")
        blind_md.append("### Key Observations (Context-Blind):")
        blind_md.append("- High CVSS vulnerabilities are flagged as critical regardless of network exposure or asset criticality.")
        blind_md.append("- No reachability or firewall validation was performed.")
        blind_md.append("- No business unit ownership or compliance SLAs assigned.")

        # --- Context-Aware Markdown ---
        aware_md = [
            "# Context-Aware Vulnerability Prioritization Report",
            "",
            f"**Methodology**: Prioritized by Context-Adjusted Business Risk using organizational RAG and LLM Intelligence ({self.llm_model} at `{self.llm_base_url}`).",
            "",
            "| Rank | Vuln ID | CVE | Target | Port | Raw CVSS | Context Risk | Adjusted Priority | Remediation SLA | Status | Business Unit |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for idx, f in enumerate(aware_findings, 1):
            status_badge = "🔴 DEAD END" if f.is_dead_end else "🟢 ACTIONABLE"
            aware_md.append(
                f"| {idx} | {f.id} | {f.cve} | `{f.target}` | {f.port} | {f.cvss_score} | **{f.context_risk_score}** | {f.adjusted_priority} | **{f.remediation_sla_days} days** | {status_badge} | {f.business_unit} |"
            )

        aware_md.append("")
        aware_md.append("## Detailed Actionable Findings & RAG Grounding")
        aware_md.append("")

        for idx, f in enumerate(aware_findings, 1):
            citations_str = ", ".join(f"`{c}`" for c in f.citations) if f.citations else "none"
            aware_md.append(f"### #{idx}. [{f.id}] {f.cve}: {f.title}")
            aware_md.append(f"- **Target**: `{f.target}:{f.port}` ({f.asset_role})")
            aware_md.append(f"- **Business Owner**: `{f.business_unit}` | **Criticality**: `{f.asset_criticality}` | **Compliance**: `{f.compliance_scope}`")
            aware_md.append(f"- **Raw CVSS**: {f.cvss_score} ({f.raw_severity}) ➔ **Context-Adjusted Risk**: **{f.context_risk_score}** ({f.adjusted_priority})")
            aware_md.append(f"- **Remediation SLA**: **{f.remediation_sla_days} days**")
            aware_md.append(f"- **Reachability Analysis**: {'⚠️ **UNEXPLOITABLE DEAD END** - ' + f.dead_end_reason if f.is_dead_end else '✅ Feasible path verified against network topology policy.'}")
            aware_md.append(f"- **Business Impact**: {f.business_impact}")
            aware_md.append(f"- **Grounded Citations**: {citations_str}")
            if f.rationale:
                aware_md.append(f"- **Agent Rationale**: {f.rationale}")
            aware_md.append("")

        return "\n".join(blind_md), "\n".join(aware_md)
