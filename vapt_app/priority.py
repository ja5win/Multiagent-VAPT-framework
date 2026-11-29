"""Prioritization helpers (Agent 3). No active scanning — retrieval + scoring.

Inputs are the *real outputs of earlier stages*:
- the scan findings (CVEs when NVD enriched them)
- the organization RAG (asset criticality / compliance / topology docs)
- an observation graph built from what recon actually reached

Outputs:
- blind baseline ranking  (pure CVSS — the "not context-aware" comparator)
- aware ranking: existing context-agent risk model (criticality, compliance
  scope, dead-end reasoning) + EPSS exploitation-probability as a second
  signal
- a topology observation graph (networkx) with shortest attack paths from
  the operator vantage
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import requests

from org_rag_phase1.src.agents.context_agent import OrgContextAgent
from org_rag_phase1.src.retrieve import retrieve_org_context

CRITICALITY_MULTIPLIER = {"high": 2.0, "medium": 1.2, "low": 0.5}
COMPLIANCE_MULTIPLIER = {"PCI-DSS": 1.5, "GDPR": 1.3}


def _bare_host(value: Any) -> str:
    """Normalize ``https://10.10.10.10:443/x`` and ``10.10.10.10:443`` to a
    host that matches the asset inventory text."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlsplit(text)
        return parsed.hostname or text.split("//", 1)[-1].split("/", 1)[0]
    return text.split("/", 1)[0].rsplit(":", 1)[0]


def _port_of(value: Any) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        if "://" in text:
            parsed = urlsplit(text)
            return int(parsed.port or (443 if parsed.scheme == "https" else 80))
        body = text.split("/", 1)[0]
        return int(body.rsplit(":", 1)[1]) if ":" in body else 0
    except (TypeError, ValueError):
        return 0


def _cvss_of(f: dict[str, Any]) -> float:
    for key in ("cvss", "cvss_hint", "cvss_score"):
        if f.get(key) is not None:
            try:
                return float(f[key])
            except (TypeError, ValueError):
                continue
    max_map = {"CRITICAL": 9.8, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 3.0}
    return max_map.get(str(f.get("severity", "")).upper(), 5.0)


def fetch_epss(cve_ids: list[str]) -> dict[str, float]:
    """FIRST.org EPSS — exploitation probability per CVE (keyless)."""
    out: dict[str, float] = {}
    for cve in cve_ids[:12]:
        try:
            r = requests.get("https://api.first.org/data/v1/epss",
                             params={"cve": cve, "scope": "time-series", "epss-severity": "all"},
                             timeout=10)
            if r.status_code == 200:
                rows = (r.json() or {}).get("data") or []
                for row in rows:
                    if row.get("epss"):
                        out[cve] = float(row["epss"])
        except requests.RequestException:
            continue
    return out


def build_observation_graph(recon_host: str, open_ports: dict[str, list[int]],
                            scan_http_ports: dict[str, list[int]]) -> dict[str, Any]:
    """NetworkX graph of what the pipeline actually observed, plus BFS shortest
    paths from the operator vantage. Used only as an analyst aid — the ranking
    math stays explainable."""
    import networkx as nx
    g = nx.DiGraph()
    g.add_node(recon_host, label="operator vantage")
    for host, ports in {**open_ports, **scan_http_ports}.items():
        for port in ports:
            node = f"{host}:{port}"
            g.add_node(node)
            g.add_edge(recon_host, node, label="reachable")
    paths: dict[str, list[str]] = {}
    for node in g.nodes:
        if node != recon_host and nx.has_path(g, recon_host, node):
            paths[node] = nx.shortest_path(g, recon_host, node)
    return {
        "nodes": g.number_of_nodes(),
        "edges": g.number_of_edges(),
        "shortest_paths_from_vantage": paths,
    }


def enrich_findings(findings: list[dict[str, Any]], base_agent: OrgContextAgent,
                    epss: dict[str, float],
                    default_target: str = "") -> list[dict[str, Any]]:
    """Context-aware enrichment of scan findings (criticality, compliance,
    dead-end status, citations) + EPSS signal when NVD produced a CVE id."""
    enriched = []
    for idx, f in enumerate(findings):
        raw_target = f.get("host") or f.get("target") or default_target
        target = _bare_host(raw_target)
        port = int(f.get("port") or _port_of(raw_target) or 0)
        base = {
            "id": f"PRI-{idx + 1}",
            "cve": f.get("cve") or f.get("cve_id") or "",
            "title": f.get("title") or f.get("detail") or f.get("tool", "finding"),
            "target": target,
            "port": port,
            "service": f.get("service") or "",
            "cvss_score": _cvss_of(f),
            "severity": f.get("severity") or "",
            "description": f.get("detail") or f.get("evidence") or "",
            "path": f.get("path") or "",
            "evidence": f.get("evidence") or "",
            "source": f.get("source") or f.get("tool") or "",
            "url": f.get("url") or "",
            "assumed_origin": f.get("assumed_origin", "management VLAN"),
        }
        enriched.append(base)
    aware = []
    for base in enriched:
        vul = base_agent.enrich_finding(base)
        row = dict(base)
        row.update({
            "adjusted_priority": vul.adjusted_priority,
            "context_risk": vul.context_risk_score,
            "sla_days": vul.remediation_sla_days,
            "citations": vul.citations,
            "dead_end": vul.is_dead_end,
            "business_impact": vul.business_impact,
            "epss": epss.get(base["cve"]) if base["cve"] else None,
        })
        aware.append(row)
    return aware


def rank_blind(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """CVSS-only comparator (the context-OFF arm): deterministic CVSS desc."""
    return sorted(findings, key=lambda f: _cvss_of(f), reverse=True)


def rank_aware(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order by the context agent's business-risk model (risk score desc,
    dead ends last). EPSS boosts near-ties marginally."""
    def key(r: dict[str, Any]):
        epss_boost = (r.get("epss") or 0.0) * 2.0
        return (0 if r.get("dead_end") else 1,
                r.get("context_risk", r.get("cvss_score", 0)) + epss_boost)
    return sorted(rows, key=key, reverse=True)


def prioritize(scan_findings: list[dict[str, Any]],
               vantage: str = "midfields-pentest",
               target: str = "") -> dict[str, Any]:
    """Full agent-3 computation. Never touches the network — EPSS is the one
    outbound call and it degrades to an honest 'unavailable' when offline."""
    vals = [f for f in scan_findings
            if isinstance(f, dict) and f.get("type") != "cve_enrichment"]
    context_agent = OrgContextAgent(context_enabled=True, use_llm=False)
    cves = [str(f.get("cve")) for f in vals if f.get("cve")]
    epss = fetch_epss(cves) if cves else {}
    aware_rows = enrich_findings(vals, context_agent, epss,
                                 default_target=_bare_host(target))
    # observation graph from recon-observed ports stored upstream in the caller
    blind = rank_blind(vals)
    return {
        "blind_ranking": blind,
        "aware_ranking": rank_aware(aware_rows),
        "context_rows": aware_rows,
        "epss": epss,
        "epss_unavailable": not epss and bool(cves),
    }
