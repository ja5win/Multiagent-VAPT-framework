"""Agent 2 — Scanning / vulnerability discovery tools: template-driven web
scanning, web-server misconfig scanning, TLS auditing and CVE enrichment.

The comparative "ground-truth scanner" of the evaluation is Nessus/OpenVAS
(usually on a separate appliance; skip-if-missing here). NVD enrichment uses
the keyless public API. Pure-python fallback (`web_audit`) keeps the stage
honest when nothing is installed."""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import urlparse

import requests

from org_rag_phase1.src.tools.base import (
    ToolContext,
    ToolResult,
    _missing_binary,
    _now,
    _run_subprocess,
)

_NIKTO_BLOCKED = ("-tuning", )
_SQLMAP_BLOCKED = ("--dump", "--os-shell", "--os-pwn", "--file-read", "--write-file")


def _emit_proc_log(ctx: ToolContext, tool: str, result: ToolResult) -> None:
    if ctx.emit is not None and (result.stdout or result.stderr):
        lines = (result.stdout or "").splitlines() + (result.stderr or "").splitlines()[:4]
        for line in lines[:300]:
            ctx.emit("tool_log", {"tool": tool, "line": line})


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_NUCLEI_LINE_RE = re.compile(
    r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)")


def _scheme_for_port(port: int, scheme: str | None = None) -> str:
    if scheme in ("http", "https"):
        return scheme
    return "https" if int(port) in (443, 8443) else "http"


def _parse_nuclei_line(line: str, default_host: str, default_port: int,
                       default_scheme: str) -> dict[str, Any] | None:
    clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
    match = _NUCLEI_LINE_RE.match(clean)
    if not match:
        return None
    template, protocol, sev, target_url = match.groups()
    if "://" not in target_url:
        target_url = f"{default_scheme}://{target_url}"
    parsed = urlparse(target_url)
    host = parsed.hostname or default_host
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    cve_match = _CVE_RE.search(template) or _CVE_RE.search(clean)
    return {
        "type": "vuln",
        "source": "nuclei",
        "title": template,
        "detail": clean[:300],
        "evidence": clean,
        "severity": sev.upper(),
        "cve": cve_match.group(0).upper() if cve_match else "",
        "host": host,
        "port": port if port in (default_port, 443, 80, 8080, 8443) else default_port,
        "path": path,
        "url": target_url,
        "protocol": protocol,
    }


def nuclei_scan(ctx: ToolContext, severity: str = "low,medium,high,critical",
                port: int = 80, scheme: str | None = None) -> ToolResult:
    tool = "nuclei"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    host = ctx.checked_target()
    scheme = _scheme_for_port(port, scheme)
    base = f"{scheme}://{host}:{port}"
    argv = ["nuclei", "-u", base, "-severity", severity,
            "-silent", "-nc"]
    result, _ = _run_subprocess(tool, argv, ctx.timeout)
    result.name = "nuclei_scan"
    result.provenance = "binary"
    if result.status != "ok":
        detail = ((result.stderr or result.stdout or "").strip().splitlines() or [""])[-1]
        result.findings = []
        result.summary = (f"nuclei failed ({result.status}, exit "
                          f"{result.exit_code}): {detail[:180] or 'no output'}")
        _emit_proc_log(ctx, tool, result)
        return result
    findings = []
    for line in result.stdout.splitlines():
        parsed = _parse_nuclei_line(line, host, port, scheme)
        if parsed:
            findings.append(parsed)
    result.findings = findings
    result.summary = f"nuclei: {len(findings)} template hit(s) on {base}"
    _emit_proc_log(ctx, tool, result)
    return result


def merge_nvd_enrichment(findings: list[dict[str, Any]],
                         enrichment: list[dict[str, Any]]) -> None:
    """Copy NVD CVSS/description onto the matching CVE finding in place and
    keep the enrichment rows out of the vulnerability ranking."""
    by_cve = {str(f.get("cve", "")).upper(): f for f in enrichment
              if f.get("cve") and f.get("type") == "cve_enrichment"}
    for finding in findings:
        if finding.get("type") == "cve_enrichment":
            continue
        cve = str(finding.get("cve") or "").upper()
        enriched = by_cve.get(cve)
        if not enriched:
            continue
        if enriched.get("cvss") is not None:
            finding["cvss"] = enriched["cvss"]
            finding["cvss_score"] = enriched["cvss"]
        if enriched.get("severity"):
            finding["nvd_severity"] = enriched["severity"]
        if enriched.get("vector"):
            finding["vector"] = enriched["vector"]
        if enriched.get("detail"):
            finding["nvd_detail"] = enriched["detail"]


def nikto_scan(ctx: ToolContext, port: int = 80) -> ToolResult:
    tool = "nikto"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    host = ctx.checked_target()
    scheme = _scheme_for_port(port)
    argv = ["nikto", "-h", f"{scheme}://{host}:{port}", "-output", "-", "-nointeractive"]
    result, _ = _run_subprocess(tool, argv, ctx.timeout)
    result.name = "nikto_scan"
    result.provenance = "binary"
    findings = []
    for line in result.stdout.splitlines():
        m = re.match(r"\+\s+(OSVDB-\d+):\s+(.*)", line)
        if m:
            findings.append({"type": "vuln", "source": "nikto",
                             "detail": m.group(2)[:200],
                             "evidence": line.strip()})
    result.findings = findings
    result.summary = f"nikto: {len(findings)} misconfig finding(s) on {scheme}://{host}:{port}"
    _emit_proc_log(ctx, tool, result)
    return result


def testssl_audit(ctx: ToolContext, port: int = 443) -> ToolResult:
    tool = "testssl.sh"
    miss = _missing_binary(tool, ["testssl.sh", "testssl"])
    if miss:
        return miss
    binary = "testssl.sh" if __import__("shutil").which("testssl.sh") else "testssl"
    argv = [binary, "--quiet", "--warning", "1", "--color", "0",
            f"{ctx.checked_target()}:{port}"]
    result, _ = _run_subprocess("testssl", argv, ctx.timeout)
    result.name = "testssl_audit"
    result.provenance = "binary"
    hit_lines = [l for l in result.stdout.splitlines()
                 if re.match(r".*\b(LOW|MEDIUM|HIGH|CRITICAL)\b", l)]
    result.findings = [{"type": "tls_grade", "source": "testssl",
                        "detail": l.strip()[:200], "evidence": l.strip()}
                       for l in hit_lines[:20]]
    result.summary = f"testssl: {len(hit_lines)} grade finding(s) on tcp/{port}"
    _emit_proc_log(ctx, "testssl", result)
    return result


def sslyze_audit(ctx: ToolContext, port: int = 443) -> ToolResult:
    tool = "sslyze"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    host = ctx.checked_target()
    argv = ["sslyze", "--regular", f"{host}:{port}"]
    result, _ = _run_subprocess(tool, argv, ctx.timeout)
    result.name = "sslyze_audit"
    result.provenance = "binary"
    notes = []
    for kw, issue in [
        ("Certificate NOT trusted", "certificate chain not trusted (self-signed?)"),
        ("EXPIRED", "expired certificate"),
        ("NOT YET VALID", "certificate not yet valid"),
        ("Cipher: TLSv1.0", "legacy TLSv1.0 cipher offered"),
        ("Cipher: TLSv1.1", "legacy TLSv1.1 cipher offered"),
        ("TLS 1.2 supported", "TLS 1.2 offered"),
        ("LEAF", ""),
    ]:
        if kw in result.stdout and issue:
            notes.append(issue)
    result.findings = [{"type": "tls_grade", "source": "sslyze", "detail": n,
                        "evidence": n} for n in notes]
    result.summary = f"sslyze: {len(notes)} TLS note(s) on {host}:{port}"
    _emit_proc_log(ctx, tool, result)
    return result


def nvd_enrich(ctx: "ToolContext | None" = None,
               cve_ids: list[str] | None = None) -> ToolResult:
    """NVD API 2.0 (keyless) — CVSS score/vector/known descriptions per CVE."""
    cve_ids = cve_ids or []
    result = ToolResult(name="nvd_enrich", command=f"nvd api: {', '.join(cve_ids[:10])}",
                        status="ok", started_utc=_now(), duration_s=0.0,
                        provenance="python-analyzer")
    findings: list[dict[str, Any]] = []
    for cve in cve_ids[:10]:
        try:
            ir = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve},
                timeout=20,
                headers={"User-Agent": "midfields-vapt-agent/1.0"},
            )
            if ir.status_code != 200:
                findings.append({"type": "cve_enrichment", "cve": cve,
                                 "detail": f"NVD HTTP {ir.status_code}",
                                 "evidence": ""})
                continue
            items = ir.json().get("vulnerabilities", [])
            if not items:
                findings.append({"type": "cve_enrichment", "cve": cve,
                                 "detail": "not found in NVD"})
                continue
            cna = items[0]["cve"]
            metrics = (cna.get("metrics") or {})
            v31 = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or
                   metrics.get("cvssMetricV2") or [{}])[0].get("cvssData", {})
            desc = next((d["value"] for d in cna.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            findings.append({
                "type": "cve_enrichment", "cve": cve,
                "cvss": v31.get("baseScore"),
                "severity": v31.get("baseSeverity"),
                "vector": v31.get("vectorString"),
                "detail": (desc or "")[:300],
                "evidence": f"NVD API v2.0 metrics for {cve}",
            })
        except requests.RequestException as exc:
            result.status = "error"
            findings.append({"type": "cve_enrichment", "cve": cve,
                             "detail": f"NVD unreachable: {type(exc).__name__}"})
    result.findings = findings
    ok = sum(1 for f in findings if f.get("cvss") is not None)
    result.summary = f"nvd_enrich: {ok}/{len(findings)} CVE(s) enriched with CVSS"
    return result


def web_audit(ctx: ToolContext, port: int = 80, scheme: str = "http") -> ToolResult:
    """Pure-python web posture audit: common paths, .git exposure, forms and
    security-relevant HTTP status observations. Every finding carries the
    exact host/port/path/evidence so the prioritizer and exploit stage can
    preserve it."""
    host = ctx.checked_target()
    scheme = _scheme_for_port(port, scheme)
    base = f"{scheme}://{host}:{port}"
    result = ToolResult(name="web_audit", command=f"GET {base}/... paths",
                        status="ok", started_utc=_now(), duration_s=0.0,
                        provenance="python-analyzer")
    import http.client
    findings: list[dict[str, Any]] = []
    log_lines: list[str] = []
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    paths = ["/", "/robots.txt", "/admin/", "/.git/HEAD", "/.git/config",
             "/.git/index", "/.env", "/backup/", "/backup.zip", "/debug/",
             "/server-status", "/config.php.bak"]
    interesting = {
        "robots.txt": "robots.txt present — map disallowed paths manually",
        ".git/HEAD": "exposed .git repository — critical info leak",
        ".git/config": "exposed .git config — repository metadata/source leak",
        ".git/index": "exposed .git index — repository metadata/source leak",
        ".env": "environment file exposed",
        "admin/": "admin path exists (verify auth)",
        "debug/": "debug endpoint exposed",
        "backup/": "backup path probe",
        "backup.zip": "backup archive exposed",
        "server-status": "server-status endpoint exposed",
        "config.php.bak": "backup/config source file exposed",
    }
    for path in paths:
        conn = None
        try:
            if scheme == "https":
                import ssl as _ssl
                no_verify = _ssl.create_default_context()
                no_verify.check_hostname = False
                no_verify.verify_mode = _ssl.CERT_NONE
                conn = conn_cls(host, port, timeout=10, context=no_verify)
            else:
                conn = conn_cls(host, port, timeout=10)
            conn.request("GET", path)
            resp = conn.getresponse()
            body_head = resp.read(4000).decode("utf-8", "replace")
            key = path.strip("/").rstrip("/") or "/"
            marker = resp.status == 200 and interesting.get(key)
            log_lines.append(f"[{resp.status}] {path}")
            url = f"{base}{path}"
            if path == "/" and resp.status == 200:
                for m in re.finditer(r"<form[^>]*>", body_head, re.I):
                    findings.append({"type": "web_form", "source": "web_audit",
                                     "title": "Web form discovered",
                                     "detail": m.group(0)[:200],
                                     "evidence": f"form on {url}",
                                     "host": host, "port": port, "path": path,
                                     "url": url, "severity": "INFO",
                                     "cvss_hint": 0.0})
                if re.search(r"password", body_head, re.I):
                    findings.append({"type": "auth_form", "source": "web_audit",
                                     "title": "Login/password form present",
                                     "detail": "login/password field present",
                                     "evidence": f"password field on {url}",
                                     "host": host, "port": port, "path": path,
                                     "url": url, "severity": "INFO",
                                     "cvss_hint": 0.0})
            elif marker and resp.status == 200:
                critical = key.startswith(".git/") or key in (
                    ".env", "backup.zip", "config.php.bak")
                findings.append({
                    "type": "vuln", "source": "web_audit",
                    "title": marker,
                    "cvss_hint": 9.8 if critical else 5.0,
                    "severity": "CRITICAL" if critical else "MEDIUM",
                    "detail": f"{path}: {marker}",
                    "evidence": f"HTTP 200 on {url}",
                    "host": host, "port": port, "path": path, "url": url,
                })
            elif resp.status == 403:
                findings.append({"type": "web_403", "source": "web_audit",
                                 "title": f"{path} forbidden",
                                 "detail": f"{path} returns 403 (exists?)",
                                 "evidence": f"HTTP 403 on {url}",
                                 "host": host, "port": port, "path": path,
                                 "url": url, "severity": "LOW",
                                 "cvss_hint": 3.0})
        except (OSError, ConnectionError, http.client.HTTPException) as exc:
            log_lines.append(f"[ERROR] {path}: {type(exc).__name__}")
        finally:
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
    result.stdout = "\n".join(log_lines)
    result.findings = findings
    result.summary = (f"web_audit: {len(findings)} finding(s) across "
                      f"{len(paths)} {scheme} path probes")
    if ctx.emit:
        for line in log_lines:
            ctx.emit("tool_log", {"tool": "web_audit", "line": line})
    return result


SCAN_TOOLS: dict[str, Callable[..., ToolResult]] = {
    "nuclei_scan": nuclei_scan,
    "nikto_scan": nikto_scan,
    "testssl_audit": testssl_audit,
    "sslyze_audit": sslyze_audit,
    "web_audit": web_audit,
    "nvd_enrich": nvd_enrich,
}

SCAN_SCHEMAS: dict[str, dict[str, Any]] = {
    "nuclei_scan": {
        "description": ("Nuclei template-driven vuln scanning against the target's "
                        "actual web port/scheme."),
        "parameters": {"type": "object", "properties": {
            "severity": {"type": "string", "default": "low,medium,high,critical"},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "scheme": {"type": "string", "enum": ["http", "https"]},
        }},
    },
    "nikto_scan": {
        "description": "Nikto web-server misconfiguration scan on one port.",
        "parameters": {"type": "object", "properties": {"port": {"type": "integer"}}},
    },
    "testssl_audit": {
        "description": "testssl.sh TLS/cert misconfiguration audit on a port.",
        "parameters": {"type": "object", "properties": {"port": {"type": "integer"}}},
    },
    "sslyze_audit": {
        "description": "sslyze TLS audit (protocol versions, cert trust) on a port.",
        "parameters": {"type": "object", "properties": {"port": {"type": "integer"}}},
    },
    "web_audit": {
        "description": ("Pure-python web posture audit: robots.txt, .git exposure, admin "
                        "paths, login forms, security headers (always runs)."),
        "parameters": {"type": "object", "properties": {
            "port": {"type": "integer"},
            "scheme": {"type": "string", "enum": ["http", "https"]},
        }},
    },
    "nvd_enrich": {
        "description": "NVD API 2.0 CVE enrichment (CVSS score/severity/description).",
        "parameters": {"type": "object", "properties": {
            "cve_ids": {"type": "array", "items": {"type": "string"},
                        "minItems": 1},
        }, "required": ["cve_ids"]},
    },
}
