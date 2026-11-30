"""Agent 1 — Recon tools: subdomain enum, port/service/banner discovery,
tech-stack fingerprinting, OSINT, DNS records. Binary-backed tools follow the
skip-if-missing policy; pure-Python analyzers (http_probe, dns_probe, tcp_probe)
always run so the recon stage never comes back empty on a fresh box."""

from __future__ import annotations

import datetime
import re
import socket
import ssl
from typing import Any, Callable
import http.client

from org_rag_phase1.src.tools.base import (
    ToolContext,
    ToolResult,
    _missing_binary,
    _now,
    _run_subprocess,
)

CANDIDATE_PORTS = (21, 22, 25, 53, 80, 110, 123, 135, 139, 143, 443, 445,
                   993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379,
                   8080, 8443, 8888, 9200, 27017)
_HTTPS_PORTS = (443, 8443, 9443)

_NMAP_BLOCKED_FLAGS = ("--script-args", "--datadir", "-iL/")


def _is_https_port(port: int) -> bool:
    return int(port) in _HTTPS_PORTS


def _emit_proc_log(ctx: ToolContext, tool: str, result: ToolResult) -> None:
    if ctx.emit is not None and result.stdout:
        for line in result.stdout.splitlines()[:400]:
            ctx.emit("tool_log", {"tool": tool, "line": line})


# --------------------------------------------------------------------------
# Binary-backed tools


def nmap_scan(ctx: ToolContext, extra_flags: str = "",
              ports: list[int] | None = None) -> ToolResult:
    tool = "nmap"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    if ports:
        argv = ["nmap", "-sV", "-sC", "-p", ",".join(str(p) for p in ports), "-oN", "-"]
    else:
        argv = ["nmap", "-sV", "-sC", "--top-ports", "1000", "-oN", "-"]
    if extra_flags:
        for flag in _NMAP_BLOCKED_FLAGS:
            if flag in extra_flags:
                return ToolResult(name=tool, command=extra_flags, status="error",
                                  started_utc=_now(), duration_s=0.0,
                                  summary=f"BLOCKED unsafe nmap flag: {flag}")
        argv += extra_flags.split()
    argv += [ctx.checked_target()]
    result, _ = _run_subprocess(tool, argv, ctx.timeout)
    result.name = "nmap_scan"
    result.provenance = "binary"
    open_ports = re.findall(r"^(\d+)/tcp\s+open", result.stdout, re.M)
    host = ctx.checked_target()
    result.findings = [
        {"type": "open_port", "host": host, "port": int(p),
         "evidence": f"nmap -sV -sC reports tcp/{p} open"}
        for p in open_ports
    ]
    result.summary = (
        f"nmap: {len(open_ports)} open port(s): {', '.join(open_ports) or 'none'}"
    )
    _emit_proc_log(ctx, tool, result)
    return result


def masscan_sweep(ctx: ToolContext, rate: int = 1000) -> ToolResult:
    """Fast TCP sweep on CANDIDATE_PORTS before the targeted nmap pass."""
    tool = "masscan"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    argv = ["masscan", ctx.checked_target(),
            "-p", ",".join(str(p) for p in CANDIDATE_PORTS),
            "--rate", str(max(rate, 1))]
    result, _ = _run_subprocess(tool, argv, ctx.timeout)
    result.name = "masscan_sweep"
    result.provenance = "binary"
    hits = re.findall(r"Discovered open port (\d+)/tcp", result.stdout)
    result.findings = [
        {"type": "open_port", "host": ctx.checked_target(), "port": int(p),
         "evidence": f"masscan sweep discovered tcp/{p}"}
        for p in hits
    ]
    summary = f"masscan: {len(hits)} open port(s)"
    if result.exit_code and result.exit_code != 0 and not hits:
        summary += " — masscan usually needs root; the targeted nmap pass covers the same range"
    result.summary = summary
    _emit_proc_log(ctx, tool, result)
    return result


def subfinder_enum(ctx: ToolContext, domain: str) -> ToolResult:
    tool = "subfinder"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    result, _ = _run_subprocess(tool, ["subfinder", "-d", domain, "-silent"], ctx.timeout)
    result.provenance = "binary"
    subs = [s.strip() for s in result.stdout.splitlines() if s.strip()]
    result.findings = [{"type": "subdomain", "value": s} for s in subs]
    result.summary = f"subfinder: {len(subs)} subdomain(s) for {domain}"
    _emit_proc_log(ctx, tool, result)
    return result


def amass_enum(ctx: ToolContext, domain: str) -> ToolResult:
    tool = "amass"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    result, _ = _run_subprocess(
        tool, ["amass", "enum", "-passive", "-d", domain, "-timeout", "3"], ctx.timeout
    )
    result.provenance = "binary"
    subs = sorted({s for s in result.stdout.splitlines() if s.strip()})
    result.findings = [{"type": "subdomain", "value": s} for s in subs]
    result.summary = f"amass passive: {len(subs)} subdomain(s) for {domain}"
    _emit_proc_log(ctx, tool, result)
    return result


def dns_probe(ctx: ToolContext) -> ToolResult:
    """DNS resolution + record enumeration (dnsx substitute, pure python)."""
    target = ctx.checked_target()
    result = ToolResult(name="dns_probe", command=f"resolve {target}",
                        status="ok", started_utc=_now(), duration_s=0.0,
                        provenance="python-analyzer")
    try:
        infos = socket.getaddrinfo(target, None)
    except OSError as exc:
        result.status = "error"
        result.summary = f"DNS resolution failed for {target}: {exc}"
        return result
    ips = sorted({i[4][0] for i in infos})
    result.stdout = "\n".join(ips)
    result.findings = [{"type": "dns_record", "record_type": "A", "value": ip}
                       for ip in ips]
    result.summary = f"dns_probe: {target} resolves to {', '.join(ips)}"
    return result


def osint_harvest(ctx: ToolContext, domain: str) -> ToolResult:
    """theHarvester passive OSINT (emails, hosts, sources)."""
    tool = "theharvester"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    result, _ = _run_subprocess(
        tool, ["theharvester", "-d", domain, "-b", "crtsh", "-l", "100"], ctx.timeout
    )
    result.provenance = "binary"
    emails = sorted({e.strip().rstrip(".") for e in
                     re.findall(r"[\w.+-]+@[\w.-]+", result.stdout)})[:40]
    result.findings = [{"type": "osint_email", "value": e} for e in emails]
    result.summary = f"theHarvester: {len(emails)} contact/source hits for {domain}"
    _emit_proc_log(ctx, tool, result)
    return result


def shodan_lookup(ctx: ToolContext, query: str) -> ToolResult:
    tool = "shodan"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    result, _ = _run_subprocess(
        tool, ["shodan", "search", "--limit", "10", query], ctx.timeout
    )
    result.provenance = "binary"
    result.summary = f"shodan: {result.status} — see output tail"
    _emit_proc_log(ctx, tool, result)
    return result


# --------------------------------------------------------------------------
# Pure-python analyzers (always available)


def _required_header_audit(headers: dict[str, str]) -> list[tuple[str, str]]:
    low = {k.lower() for k in headers}
    return [
        (h, msg) for h, msg in [
            ("Strict-Transport-Security", "HSTS not sent"),
            ("X-Content-Type-Options", "X-Content-Type-Options missing (MIME sniffing)"),
            ("X-Frame-Options", "clickjacking protection missing"),
            ("Content-Security-Policy", "CSP not deployed"),
            ("Referrer-Policy", "Referrer-Policy not set"),
        ] if h.lower() not in low
    ]


def _tech_guess(headers: dict[str, str], body: str) -> list[str]:
    tech: list[str] = []
    server = headers.get("Server", "")
    xpb = headers.get("X-Powered-By", "")
    if server:
        tech.append(f"Server:{server}")
    if xpb:
        tech.append(f"PoweredBy:{xpb}")
    low = body.lower()
    for marker, label in [
        ("wp-content", "WordPress"), ("drupal", "Drupal"), ("confluence", "Confluence"),
        ("bootstrap", "Bootstrap"), ("jquery", "jQuery"), ("react", "React"),
        ("stripe", "Stripe checkout"), ("django", "Django"), ("flask", "Flask"),
    ]:
        if marker in low:
            tech.append(label)
    return tech[:8]


def _tls_posture(target: str, port: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Weak-TLS/cert findings (testssl.sh-lite semantics, pure python)."""
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    try:
        pem = ssl.get_server_certificate((target, port))
    except (OSError, ssl.SSLError) as exc:
        return ([{"type": "tls_issue", "host": target, "port": port,
                  "issue": "tls_not_inspectable",
                  "evidence": f"TLS probe failed: {type(exc).__name__}"}],
                [f"tls: not inspectable ({type(exc).__name__})"])
    try:
        cert = ssl._ssl._test_decode_cert(pem)  # type: ignore[attr-defined]
    except Exception:
        return [], ["tls: cert fetched (details unavailable)"]
    cn = next((v for r in cert.get("subject", ()) for k, v in r
               if k == "commonName"), "?")
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expires = datetime.datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc)
            days = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        except ValueError:
            days = None
        if days is not None and days < 0:
            findings.append({"type": "tls_issue", "host": target, "port": port,
                             "issue": "expired_certificate",
                             "evidence": f"certificate expired on {not_after}"})
            notes.append(f"tls: EXPIRED certificate ({not_after})")
        elif days is not None and days < 90:
            findings.append({"type": "tls_issue", "host": target, "port": port,
                             "issue": "short_lived_certificate",
                             "evidence": f"certificate expires in {days} days ({not_after})"})
            notes.append(f"tls: expires in {days}d (CN={cn})")
        elif days is not None:
            notes.append(f"tls: cert valid for {days}d (CN={cn})")
    if cn == "?":
        notes.append("tls: CN unavailable")
    return findings, notes


def http_probe(ctx: ToolContext, ports: list[int] | None = None) -> ToolResult:
    """httpx/wappalyzer substitute: live HTTP(S) reachability, headers, page
    title, technology guesses, TLS/cert posture, security-header audit."""
    target = ctx.checked_target()
    ports = ports or [80, 443, 8080]
    result = ToolResult(name="http_probe", command=f"probe http(s)://{target}",
                        status="ok", started_utc=_now(), duration_s=0.0,
                        provenance="python-analyzer")
    findings: list[dict[str, Any]] = []
    log_lines: list[str] = []
    for port in ports:
        conn = None
        try:
            if _is_https_port(port):
                no_verify = ssl.create_default_context()
                no_verify.check_hostname = False
                no_verify.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(target, port, timeout=10,
                                                   context=no_verify)
                tls_findings, tls_notes = _tls_posture(target, port)
                findings.extend(tls_findings)
                if tls_notes:
                    log_lines.append(f"[{port}] {tls_notes[0]}")
            else:
                conn = http.client.HTTPConnection(target, port, timeout=10)
            conn.request("GET", "/")
            resp = conn.getresponse()
            headers = dict(resp.getheaders())
            body = resp.read(20000).decode("utf-8", "replace")
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
            tech = _tech_guess(headers, body)
            log_lines.append(f"[{port}] HTTP {resp.status} {resp.reason} — {', '.join(tech) or 'no tech markers'}")
            findings.append({
                "type": "http_service", "host": target, "port": port,
                "status_code": resp.status,
                "server": headers.get("Server", ""),
                "title": (title_m.group(1).strip()[:80] if title_m else ""),
                "technologies": tech,
                "evidence": (
                    f"HTTP {resp.status} on tcp/{port}; "
                    f"Server: {headers.get('Server', '(none)')}"
                ),
            })
            for header, msg in _required_header_audit(headers):
                findings.append({"type": "missing_header", "host": target,
                                 "port": port, "header": header,
                                 "evidence": msg})
        except (OSError, ConnectionError, http.client.HTTPException) as exc:
            log_lines.append(f"[{port}] unreached ({type(exc).__name__})")
            findings.append({
                "type": "http_unreachable", "host": target, "port": port,
                "evidence": f"tcp/{port} did not answer HTTP: {type(exc).__name__}",
            })
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    result.stdout = "\n".join(log_lines)
    result.findings = findings
    reached = sum(1 for f in findings if f["type"] == "http_service")
    result.summary = f"http_probe: reached {reached}/{len(ports)} port(s) on {target}"
    if ctx.emit:
        for line in log_lines:
            ctx.emit("tool_log", {"tool": "http_probe", "line": line})
    return result


def tcp_probe(ctx: ToolContext, ports: list[int]) -> ToolResult:
    """Socket connect sweep (pure python, always runs)."""
    target = ctx.checked_target()
    result = ToolResult(name="tcp_probe", command=f"connect {target} {ports}",
                        status="ok", started_utc=_now(), duration_s=0.0,
                        provenance="python-analyzer")
    open_ports: list[int] = []
    for port in ports:
        s = socket.socket()
        s.settimeout(2.0)
        try:
            s.connect((target, port))
            open_ports.append(port)
        except OSError:
            pass
        finally:
            s.close()
    result.stdout = "\n".join(f"{p} open" for p in open_ports)
    result.findings = [
        {"type": "open_port", "host": target, "port": p,
         "evidence": "tcp_probe connect() succeeded"}
        for p in open_ports
    ]
    result.summary = f"tcp_probe: {len(open_ports)} open of {len(ports)} attempted"
    return result


RECON_TOOLS: dict[str, Callable[..., ToolResult]] = {
    "nmap_scan": nmap_scan,
    "masscan_sweep": masscan_sweep,
    "subfinder_enum": subfinder_enum,
    "amass_enum": amass_enum,
    "osint_harvest": osint_harvest,
    "shodan_lookup": shodan_lookup,
    "dns_probe": dns_probe,
    "http_probe": http_probe,
    "tcp_probe": tcp_probe,
}

RECON_TYPES = ["port", "dns", "http", "osint"]

RECON_SCHEMAS: dict[str, dict[str, Any]] = {
    "nmap_scan": {
        "description": "Port + service + banner discovery (nmap -sV -sC).",
        "parameters": {"type": "object", "properties": {
            "extra_flags": {"type": "string"},
            "ports": {"type": "array", "items": {"type": "integer"}},
        }},
    },
    "masscan_sweep": {
        "description": "Fast large-range TCP sweep before the targeted nmap pass.",
        "parameters": {"type": "object", "properties": {
            "rate": {"type": "integer", "default": 1000},
        }},
    },
    "subfinder_enum": {
        "description": "Passive subdomain enumeration (subfinder).",
        "parameters": {"type": "object", "properties": {"domain": {"type": "string"}}},
        "required": ["domain"],
    },
    "amass_enum": {
        "description": "OWASP Amass passive subdomain/DNS enumeration.",
        "parameters": {"type": "object", "properties": {"domain": {"type": "string"}}},
        "required": ["domain"],
    },
    "osint_harvest": {
        "description": "theHarvester OSINT (emails/hosts/sources) for a domain.",
        "parameters": {"type": "object", "properties": {"domain": {"type": "string"}}},
        "required": ["domain"],
    },
    "shodan_lookup": {
        "description": "Shodan CLI exposure lookup for a query string.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}},
        "required": ["query"],
    },
    "dns_probe": {
        "description": "Resolve A records + DNS posture (dnsx substitute, always runs).",
        "parameters": {"type": "object"},
    },
    "http_probe": {
        "description": ("HTTP/S reachability, headers, tech fingerprint, TLS cert "
                        "posture and required security-header audit (httpx/wappalyzer "
                        "substitute, always runs)."),
        "parameters": {"type": "object", "properties": {
            "ports": {"type": "array", "items": {"type": "integer"}},
        }},
    },
    "tcp_probe": {
        "description": "Pure-python TCP connect sweep on a port list.",
        "parameters": {"type": "object", "properties": {
            "ports": {"type": "array", "items": {"type": "integer"}},
        }},
        "required": ["ports"],
    },
}
