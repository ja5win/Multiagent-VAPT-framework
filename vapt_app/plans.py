"""Deterministic per-stage tool plans.

Purpose (twofold, honestly documented):
1. When the local model is unreachable (or dies mid-loop) the pipeline still
   runs — these exact calls execute through the normal safety rails, and the
   run is labelled ``fallback-deterministic`` everywhere it is shown.
2. They are the canonical example a VAPT operator can read to see, before any
   model runs, exactly what "the agent" will do.
"""

from __future__ import annotations


def recon_plan(target: str, ports: list[int]) -> list[tuple[str, dict]]:
    return [
        ("masscan_sweep", {"rate": 2000}),
        ("nmap_scan", {"extra_flags": "", "ports": ports}),
        ("http_probe", {"ports": ports}),
        ("dns_probe", {}),
    ]


def scan_plan(target: str, ports: list[int], scheme: str = "http") -> list[tuple[str, dict]]:
    primary = ports[0] if ports else 80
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


def exploit_plan(host: str, sqli_path: str, sqli_params: dict[str, str],
                 port: int) -> list[tuple[str, dict]]:
    param = next(iter(sqli_params), "username")
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{host}:{port}{sqli_path}"
    return [
        ("web_path_check", {"port": port, "paths": ["/.git/HEAD", "/.git/config"],
                            "scheme": scheme}),
        ("sqli_probe", {"port": port, "path": sqli_path,
                        "params": sqli_params, "use_post": True}),
        ("sqlmap_check", {"url": url, "param": param, "port": port}),
        ("auth_bypass_probe", {"port": port, "path": "/login"}),
        ("ffuf_fuzz", {"port": port, "profile": "git", "scheme": scheme}),
    ]


def extract_host_from_url(url: str) -> str:
    body = url.split("://", 1)[1] if "://" in url else url
    return body.split("/", 1)[0].rsplit(":", 1)[0] if ":" in body.split("/", 1)[0] \
        else body.split("/", 1)[0]
