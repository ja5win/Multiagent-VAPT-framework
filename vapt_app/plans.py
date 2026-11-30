"""Deterministic fallback plans for the discovery stages.

These are the exact calls the pipeline executes when the local model is
unreachable (or dies mid-loop); the run is labelled ``fallback-deterministic``
everywhere it is shown. The same lists are the canonical readable description
of what each discovery stage does before any model runs.
"""

from __future__ import annotations


def recon_plan(target: str, ports: list[int], domain: str = "") -> list[tuple[str, dict]]:
    calls: list[tuple[str, dict]] = [
        ("dns_probe", {}),
        ("masscan_sweep", {"rate": 2000}),
        ("nmap_scan", {"extra_flags": "", "ports": ports}),
        ("http_probe", {"ports": ports}),
    ]
    if (domain or "").strip():
        calls += [
            ("amass_enum", {"domain": domain.strip()}),
            ("osint_harvest", {"domain": domain.strip()}),
        ]
    return calls


def scan_plan(target: str, ports: list[int], scheme: str = "http") -> list[tuple[str, dict]]:
    primary = next((p for p in (443, 8443) if p in ports),
                   ports[0] if ports else 80)
    scheme = "https" if primary in (443, 8443) else scheme
    calls: list[tuple[str, dict]] = [
        ("web_audit", {"port": primary, "scheme": scheme}),
        ("nuclei_scan", {"severity": "low,medium,high,critical",
                         "port": primary, "scheme": scheme}),
        ("nikto_scan", {"port": primary}),
    ]
    if scheme == "https":
        calls.append(("sslyze_audit", {"port": primary}))
    return calls
