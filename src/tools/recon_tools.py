"""Agent 1 — Recon tools: subdomain enum, port/service/banner discovery,
tech-stack fingerprinting, OSINT, DNS records. Binary-backed tools follow the
skip-if-missing policy; pure-Python analyzers (http_probe, dns_probe, tcp_probe)
always run so the recon stage never comes back empty on a fresh box."""

from __future__ import annotations

import datetime
import re
import shutil
import socket
import ssl
import subprocess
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
_TLS_VERSION_LABELS = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)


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


def _cookie_flag_audit(target: str, port: int, set_cookies: list[str],
                       secure: bool, vhost: str = "") -> list[dict[str, Any]]:
    """Audit every Set-Cookie header (not just the last one)."""
    findings: list[dict[str, Any]] = []
    for raw in set_cookies:
        first = raw.split(";", 1)[0].strip()
        name = first.split("=", 1)[0].strip()
        if not name:
            continue
        attrs = {part.split("=", 1)[0].strip().lower()
                 for part in raw.split(";")[1:]}
        missing = ["HttpOnly"] if "httponly" not in attrs else []
        if secure and "secure" not in attrs:
            missing.append("Secure")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if missing:
            findings.append({
                "type": "cookie_issue", "source": "http_probe",
                "host": target, "port": port, "vhost": vhost,
                "cookie_name": name, "missing": missing,
                "evidence": (f"Set-Cookie {name!r} missing "
                             f"{'/'.join(missing)} attributes"),
            })
    return findings


def _tls_version_findings(
    target: str, port: int, accepted: dict[str, bool],
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    if accepted.get("TLSv1"):
        findings.append({"type": "tls_issue", "host": target, "port": port,
                         "issue": "legacy_tls_1_0", "protocol": "TLSv1.0",
                         "evidence": "server completed a TLS 1.0 handshake"})
    if accepted.get("TLSv1.1"):
        findings.append({"type": "tls_issue", "host": target, "port": port,
                         "issue": "legacy_tls_1_1", "protocol": "TLSv1.1",
                         "evidence": "server completed a TLS 1.1 handshake"})
    if not accepted.get("TLSv1.3"):
        findings.append({"type": "tls_issue", "host": target, "port": port,
                         "issue": "tls_1_3_not_offered", "protocol": "TLSv1.3",
                         "evidence": "server did not negotiate TLS 1.3"})
    offered = [label for label in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
               if accepted.get(label)]
    if offered:
        notes.append("tls: accepted " + ", ".join(offered))
    return findings, notes


def _probe_tls_version(target: str, port: int, version: ssl.TLSVersion,
                       server_hostname: str | None) -> tuple[bool, str]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError as exc:
            return False, f"cipher policy: {exc.reason or exc}"
    try:
        context.minimum_version = version
        context.maximum_version = version
    except (ValueError, ssl.SSLError) as exc:
        return False, f"version unsupported: {exc}"
    try:
        with socket.create_connection((target, port), timeout=3) as sock:
            sock.settimeout(3)
            with context.wrap_socket(sock, server_hostname=server_hostname):
                return True, ""
    except (OSError, ssl.SSLError, ValueError) as exc:
        return False, type(exc).__name__


def _fetch_peer_cert(target: str, port: int,
                     server_hostname: str | None) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((target, port), timeout=5) as sock:
        sock.settimeout(5)
        with context.wrap_socket(sock, server_hostname=server_hostname) as tls:
            der = tls.getpeercert(binary_form=True)
    return ssl.DER_cert_to_PEM_cert(der)


def _cert_details(pem: str) -> dict[str, Any]:
    """Parse a certificate through public APIs, never ``_ssl._test_decode_cert``."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        x509 = None
    if x509 is not None:
        try:
            cert = x509.load_pem_x509_certificate(pem.encode())
            names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            not_after = getattr(cert, "not_valid_after_utc", None)
            if not_after is None:
                not_after = cert.not_valid_after.replace(
                    tzinfo=datetime.timezone.utc)
            return {"cn": names[0].value if names else "?",
                    "not_after": not_after, "not_after_text": str(not_after)}
        except Exception:
            return {}
    openssl = shutil.which("openssl")
    if not openssl:
        return {}
    try:
        proc = subprocess.run(
            [openssl, "x509", "-noout", "-subject", "-enddate"],
            input=pem, text=True, capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0:
        return {}
    cn = "?"
    match = re.search(r"CN\s*=\s*([^,\n]+)", proc.stdout)
    if match:
        cn = match.group(1).strip()
    not_after = None
    match = re.search(r"notAfter=(.+)", proc.stdout)
    if match:
        text = match.group(1).strip()
        try:
            not_after = datetime.datetime.strptime(
                text, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc)
        except ValueError:
            not_after = None
        return {"cn": cn, "not_after": not_after, "not_after_text": text}
    return {"cn": cn, "not_after": None, "not_after_text": ""}


def _tls_posture(target: str, port: int,
                 server_hostname: str | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Weak-TLS/cert findings (testssl.sh-lite semantics, pure python).

    Version support is recorded with real handshakes in a fresh SSLContext per
    protocol; certificate details are parsed through ``cryptography`` when
    installed, otherwise through the ``openssl`` CLI.
    """
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    accepted: dict[str, bool] = {}
    errors: dict[str, str] = {}
    for label, version in _TLS_VERSION_LABELS:
        ok, error = _probe_tls_version(
            target, port, version, server_hostname or target)
        accepted[label] = ok
        if error:
            errors[label] = error
    if not any(accepted.values()):
        detail = next(iter(errors.values()), "no version negotiated")
        return ([{"type": "tls_issue", "host": target, "port": port,
                  "issue": "tls_not_inspectable",
                  "evidence": f"TLS probe failed: {detail}"}],
                [f"tls: not inspectable ({detail})"])
    version_findings, version_notes = _tls_version_findings(
        target, port, accepted)
    findings.extend(version_findings)
    notes.extend(version_notes)

    try:
        pem = _fetch_peer_cert(target, port, server_hostname or target)
    except (OSError, ssl.SSLError) as exc:
        notes.append(f"tls: cert unavailable ({type(exc).__name__})")
        return findings, notes
    details = _cert_details(pem)
    if not details:
        notes.append("tls: cert fetched (details unavailable)")
        return findings, notes
    cn = details.get("cn", "?")
    expires = details.get("not_after")
    not_after = details.get("not_after_text", "")
    if expires is not None:
        days = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        if days < 0:
            findings.append({"type": "tls_issue", "host": target, "port": port,
                             "issue": "expired_certificate",
                             "evidence": f"certificate expired on {not_after}"})
            notes.append(f"tls: EXPIRED certificate ({not_after})")
        elif days < 90:
            findings.append({"type": "tls_issue", "host": target, "port": port,
                             "issue": "short_lived_certificate",
                             "evidence": f"certificate expires in {days} days ({not_after})"})
            notes.append(f"tls: expires in {days}d (CN={cn})")
        else:
            notes.append(f"tls: cert valid for {days}d (CN={cn})")
    elif cn == "?":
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
                tls_findings, tls_notes = _tls_posture(
                    target, port, ctx.vhost or None)
                findings.extend(tls_findings)
                if tls_notes:
                    log_lines.append(f"[{port}] {tls_notes[0]}")
            else:
                conn = http.client.HTTPConnection(target, port, timeout=10)
            conn.request("GET", "/", headers=ctx.request_headers())
            resp = conn.getresponse()
            raw_headers = resp.getheaders()
            headers: dict[str, str] = {}
            for key, value in raw_headers:
                headers.setdefault(key, value)
            set_cookies = [value for key, value in raw_headers
                           if key.lower() == "set-cookie"]
            body = resp.read(20000).decode("utf-8", "replace")
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
            tech = _tech_guess(headers, body)
            log_lines.append(f"[{port}] HTTP {resp.status} {resp.reason} — {', '.join(tech) or 'no tech markers'}")
            findings.append({
                "type": "http_service", "host": target, "port": port,
                "vhost": ctx.vhost, "status_code": resp.status,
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
                                 "port": port, "vhost": ctx.vhost,
                                 "header": header, "evidence": msg})
            findings.extend(_cookie_flag_audit(
                target, port, set_cookies, _is_https_port(port), ctx.vhost))
        except (OSError, ConnectionError, http.client.HTTPException) as exc:
            log_lines.append(f"[{port}] unreached ({type(exc).__name__})")
            findings.append({
                "type": "http_unreachable", "host": target, "port": port,
                "vhost": ctx.vhost,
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
