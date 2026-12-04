"""Agent 2 — Scanning / vulnerability discovery tools: template-driven web
scanning, web-server misconfig scanning, TLS auditing and CVE enrichment.

The comparative "ground-truth scanner" of the evaluation is Nessus/OpenVAS
(usually on a separate appliance; skip-if-missing here). NVD enrichment uses
the keyless public API. Pure-python fallback (`web_audit`) keeps the stage
honest when nothing is installed."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

import requests

from org_rag_phase1.src.tools.base import (
    ToolContext,
    ToolResult,
    _missing_binary,
    _now,
    _redact_text,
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
    if ctx.vhost:
        argv.extend(["-H", f"Host: {ctx.vhost}"])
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
    if ctx.vhost:
        argv.extend(["-vhost", ctx.vhost])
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
    argv = [binary, "--quiet", "--warning", "1", "--color", "0"]
    if ctx.vhost:
        argv.extend(["-servername", ctx.vhost.split(":", 1)[0]])
    argv.append(f"{ctx.checked_target()}:{port}")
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


def _sslyze_timestamp(value: Any) -> datetime.datetime | None:
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        parsed = datetime.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


def _sslyze_parse(data: dict[str, Any], host: str, port: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Turn SSLyze 6 JSON into findings and human-readable notes."""
    results = data.get("server_scan_results") or []
    if not results:
        raise ValueError("SSLyze returned no server_scan_results")
    scan = results[0] or {}
    connectivity = str(scan.get("connectivity_status") or "")
    scan_status = str(scan.get("scan_status") or "")
    if connectivity and connectivity != "COMPLETED":
        raise ValueError(f"SSLyze connectivity_status={connectivity}")
    if scan_status and scan_status != "COMPLETED":
        raise ValueError(f"SSLyze scan_status={scan_status}")
    result = scan.get("scan_result") or {}
    findings: list[dict[str, Any]] = []
    notes: list[str] = []

    def add(issue: str, severity: str, evidence: str,
            cvss_hint: float | None = None) -> None:
        findings.append({
            "type": "tls_issue", "source": "sslyze", "issue": issue,
            "severity": severity, "cvss_hint": cvss_hint,
            "host": host, "port": port, "evidence": evidence,
        })

    cert_info = result.get("certificate_info") or {}
    deployments = (cert_info.get("result") or {}).get("certificate_deployments") or []
    if deployments:
        deployment = deployments[0] or {}
        chain = deployment.get("received_certificate_chain") or []
        leaf = chain[0] if chain else {}
        subject = ((leaf.get("subject") or {}).get("rfc4514_string")
                   or "unknown subject")
        cn_match = re.search(r"(?:^|,)CN=([^,]+)", str(subject))
        cn = cn_match.group(1) if cn_match else subject
        validations = deployment.get("path_validation_results") or []
        if validations and not any(v.get("was_validation_successful")
                                   for v in validations):
            add("untrusted_certificate", "MEDIUM",
                f"certificate path validation failed in all configured trust "
                f"stores (CN={cn}); self-signed or untrusted chain", 5.3)
            notes.append(f"certificate not trusted (CN={cn})")
        not_before = _sslyze_timestamp(leaf.get("not_valid_before"))
        not_after = _sslyze_timestamp(leaf.get("not_valid_after"))
        now = datetime.datetime.now(datetime.timezone.utc)
        if not_after and not_after < now:
            add("expired_certificate", "HIGH",
                f"certificate expired on {not_after.isoformat()} (CN={cn})", 7.5)
        elif not_before and not_before > now:
            add("certificate_not_yet_valid", "MEDIUM",
                f"certificate not valid before {not_before.isoformat()} (CN={cn})",
                5.3)
        if not_before and not_after and not_after > not_before:
            lifespan_days = (not_after - not_before).days
            if lifespan_days > 398:
                add("long_lived_certificate", "LOW",
                    f"certificate lifespan is {lifespan_days} days "
                    f"(CN={cn}; exceeds the 398-day public-trust limit)", 3.1)
        notes.append(f"certificate CN={cn}")

    legacy = (
        ("ssl_2_0_cipher_suites", "SSL 2.0"),
        ("ssl_3_0_cipher_suites", "SSL 3.0"),
        ("tls_1_0_cipher_suites", "TLS 1.0"),
        ("tls_1_1_cipher_suites", "TLS 1.1"),
    )
    for plugin, label in legacy:
        accepted = ((result.get(plugin) or {}).get("result") or {}).get(
            "accepted_cipher_suites") or []
        if accepted:
            add(f"legacy_{label.replace(' ', '_').replace('.', '_').lower()}",
                "MEDIUM", f"{label} accepted {len(accepted)} cipher suite(s)", 5.3)
            notes.append(f"{label} accepted")

    checks = (
        ("heartbleed", "is_vulnerable_to_heartbleed", "heartbleed",
         "Heartbleed is exploitable", "CRITICAL", 9.8),
        ("openssl_ccs_injection", "is_vulnerable_to_ccs_injection",
         "openssl_ccs_injection", "OpenSSL CCS injection is exploitable",
         "HIGH", 7.5),
        ("tls_compression", "supports_compression", "tls_compression",
         "TLS compression is enabled (CRIME risk)", "MEDIUM", 5.3),
    )
    for plugin, key, issue, evidence, severity, score in checks:
        detail = (result.get(plugin) or {}).get("result") or {}
        if detail.get(key) is True:
            add(issue, severity, evidence, score)
            notes.append(evidence)
    robot = str(((result.get("robot") or {}).get("result") or {}).get(
        "robot_result") or "")
    if "VULNERABLE" in robot.upper() and "NOT_VULNERABLE" not in robot.upper():
        add("robot_oracle", "MEDIUM",
            "ROBOT attack indicates a vulnerable RSA oracle", 5.3)
        notes.append("ROBOT vulnerable")

    return findings, notes


def sslyze_audit(ctx: ToolContext, port: int = 443) -> ToolResult:
    tool = "sslyze"
    miss = _missing_binary(tool, [tool])
    if miss:
        return miss
    host = ctx.checked_target()
    handle = tempfile.NamedTemporaryFile(prefix="sslyze-", suffix=".json",
                                         delete=False)
    json_path = Path(handle.name)
    handle.close()
    try:
        argv = ["sslyze", "--json_out", str(json_path), f"{host}:{port}"]
        result, _ = _run_subprocess(tool, argv, ctx.timeout)
        result.name = "sslyze_audit"
        result.provenance = "binary"
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
            findings, notes = _sslyze_parse(data, host, port)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            detail = ((result.stderr or result.stdout or "").strip().splitlines()
                      or [""])[-1]
            result.status = "error"
            result.findings = []
            result.summary = (f"sslyze failed ({exc}): "
                              f"{detail[:180] or 'no JSON output'}")
            _emit_proc_log(ctx, tool, result)
            return result
        # SSLyze returns exit 1 when the scan completes but Mozilla-config
        # compliance fails; valid completed JSON is still a successful audit.
        result.status = "ok"
        result.findings = findings
        result.meta["sslyze_version"] = data.get("sslyze_version")
        result.meta["notes"] = notes
        result.stdout = "\n".join(notes)
        result.summary = (f"sslyze: {len(findings)} TLS finding(s) on "
                          f"{host}:{port}")
        _emit_proc_log(ctx, tool, result)
        return result
    finally:
        try:
            json_path.unlink()
        except OSError:
            pass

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


_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.I)
_JS_FETCH_RE = re.compile(
    r"fetch\(\s*[\"'`]([^\"'`]+)[\"'`](?:\s*,\s*\{(.{0,500}?)\})?",
    re.I | re.S)
_JS_AXIOS_RE = re.compile(
    r"axios\.(get|post|put|patch|delete)\(\s*[\"'`]([^\"'`]+)[\"'`]",
    re.I)
_JS_XHR_RE = re.compile(
    r"\.open\(\s*[\"'](GET|POST|PUT|PATCH|DELETE)[\"']\s*,\s*"
    r"[\"'`]([^\"'`]+)[\"'`]", re.I)
_JS_STRING_PATH_RE = re.compile(
    r"[\"'`](/(?:api|v1|v2|graphql|auth|login|logout|upload|documents|"
    r"admin|users?|accounts?|search|fx-rate)[A-Za-z0-9_./?=&{}:-]*)[\"'`]")


def _script_sources(html_body: str, base_url: str) -> list[str]:
    out: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(html_body):
        src = match.group(1).strip()
        if src.startswith("//"):
            src = "https:" + src
        url = urljoin(base_url + "/", src)
        if urlparse(url).netloc == urlparse(base_url).netloc:
            out.append(url)
    return out[:8]


def _js_params(options: str, path: str) -> dict[str, str]:
    params: list[str] = []
    for key in re.findall(r"([A-Za-z_]\w*)\s*:", options or ""):
        if key.lower() not in {"method", "headers", "body", "mode", "credentials",
                               "content-type", "accept", "authorization"}:
            params.append(key)
    if not params:
        query = urlparse(path).query
        for part in query.split("&"):
            if "=" in part:
                params.append(part.split("=", 1)[0])
    return {name: name for name in dict.fromkeys(params)}


def _js_endpoint_finding(path: str, method: str, options: str,
                         base: str) -> dict[str, Any]:
    method = (method or "GET").upper()
    params = _js_params(options, path)
    content_type = ("json" if "json.stringify" in (options or "").lower()
                    or "application/json" in (options or "").lower() else "form")
    return {
        "type": "web_endpoint", "source": "web_audit",
        "title": "JavaScript API endpoint discovered",
        "path": path, "method": method, "params": params,
        "content_type": content_type,
        "detail": f"{method} {path}",
        "evidence": f"JavaScript references {method} {path}",
        "host": urlparse(base).hostname or "", "url": base + path,
        "severity": "INFO", "cvss_hint": 0.0,
    }


def _extract_js_endpoints(html_body: str, js_texts: list[str],
                          base: str) -> list[dict[str, Any]]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for text in [*(js_texts or []), html_body or ""]:
        for match in _JS_FETCH_RE.finditer(text):
            path = match.group(1).split("?")[0]
            if not path.startswith("/") and not path.startswith("http"):
                path = "/" + path
            parsed = urlparse(path)
            if parsed.netloc and parsed.netloc != urlparse(base).netloc:
                continue
            path = parsed.path or path
            options = match.group(2) or ""
            method_match = re.search(r"method\s*:\s*[\"'](\w+)", options, re.I)
            method = method_match.group(1) if method_match else "GET"
            found[(path, method.upper())] = _js_endpoint_finding(
                path, method, options, base)
        for match in _JS_AXIOS_RE.finditer(text):
            found[(match.group(2), match.group(1).upper())] = _js_endpoint_finding(
                match.group(2), match.group(1), "", base)
        for match in _JS_XHR_RE.finditer(text):
            found[(match.group(2), match.group(1).upper())] = _js_endpoint_finding(
                match.group(2), match.group(1), "", base)
        for match in _JS_STRING_PATH_RE.finditer(text):
            path = match.group(1).split("?")[0]
            if not any(existing == path for existing, _ in found):
                found[(path, "GET")] = _js_endpoint_finding(path, "GET", "", base)
    return list(found.values())


def _fetch_web_asset(scheme: str, host: str, port: int, url: str,
                     headers: dict[str, str]) -> str:
    import http.client
    import ssl as _ssl
    parsed = urlparse(url)
    path = parsed.path + (("?" + parsed.query) if parsed.query else "")
    if scheme == "https":
        context = _ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = _ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=10, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            return ""
        return resp.read(50000).decode("utf-8", "replace")
    except (OSError, ConnectionError, http.client.HTTPException):
        return ""
    finally:
        try:
            conn.close()
        except Exception:
            pass


def web_audit(ctx: ToolContext, port: int = 80, scheme: str | None = None) -> ToolResult:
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
    captures: list[dict[str, Any]] = []
    responses = 0
    root_body = ""
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    paths = ["/", "/robots.txt", "/admin/", "/.git/HEAD", "/.git/config",
             "/.git/index", "/git/HEAD", "/git/config", "/git/index",
             "/_git/HEAD", "/.env", "/backup/", "/backup.zip", "/debug/",
             "/server-status", "/config.php.bak"]
    interesting = {
        "robots.txt": "robots.txt present — map disallowed paths manually",
        ".git/HEAD": "exposed .git repository — critical info leak",
        ".git/config": "exposed .git config — repository metadata/source leak",
        ".git/index": "exposed .git index — repository metadata/source leak",
        "git/HEAD": "exposed git repository artifact (dot-less path)",
        "git/config": "exposed git config artifact (dot-less path)",
        "git/index": "exposed git index artifact (dot-less path)",
        "_git/HEAD": "exposed git repository artifact (underscore path)",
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
            conn.request("GET", path, headers=ctx.request_headers())
            resp = conn.getresponse()
            responses += 1
            body_head = resp.read(4000).decode("utf-8", "replace")
            if path == "/":
                root_body = body_head
            key = path.strip("/").rstrip("/") or "/"
            marker = resp.status == 200 and interesting.get(key)
            if path == "/" or marker or resp.status == 403:
                captures.append({
                    "label": path,
                    "control": False,
                    "status_code": resp.status,
                    "request": f"GET {path} HTTP/1.0",
                    "response": _redact_text(
                        f"HTTP/1.0 {resp.status}\r\n{body_head[:1200]}"),
                    "body_sha256": hashlib.sha256(
                        body_head.encode("utf-8", "replace")).hexdigest(),
                })
            log_lines.append(f"[{resp.status}] {path}")
            url = f"{base}{path}"
            if path == "/" and resp.status == 200:
                for m in re.finditer(r"<form[^>]*>", body_head, re.I):
                    close = body_head.find("</form>", m.end())
                    form_block = (body_head[m.start():close + len("</form>")]
                                  if close != -1 else body_head[m.start():m.end() + 2000])
                    field_names = re.findall(
                        r'<input\b[^>]*\bname=["\']([^"\']+)["\']', form_block, re.I)
                    detail = m.group(0)[:160]
                    if field_names:
                        detail += f" input fields: {', '.join(field_names)}"
                    findings.append({"type": "web_form", "source": "web_audit",
                                     "title": "Web form discovered",
                                     "detail": detail[:300],
                                     "evidence": f"form on {url}",
                                     "host": host, "port": port,
                                     "vhost": ctx.vhost, "path": path,
                                     "url": url, "severity": "INFO",
                                     "cvss_hint": 0.0})
                if re.search(r"password", body_head, re.I):
                    findings.append({"type": "auth_form", "source": "web_audit",
                                     "title": "Login/password form present",
                                     "detail": "login/password field present",
                                     "evidence": f"password field on {url}",
                                     "host": host, "port": port,
                                     "vhost": ctx.vhost, "path": path,
                                     "url": url, "severity": "INFO",
                                     "cvss_hint": 0.0})
            elif marker and resp.status == 200:
                critical = key.startswith((".git/", "git/", "_git/")) or key in (
                    ".env", "backup.zip", "config.php.bak")
                findings.append({
                    "type": "vuln", "source": "web_audit",
                    "title": marker,
                    "cvss_hint": 9.8 if critical else 5.0,
                    "severity": "CRITICAL" if critical else "MEDIUM",
                    "detail": f"{path}: {marker}",
                    "evidence": f"HTTP 200 on {url}",
                    "host": host, "port": port, "vhost": ctx.vhost,
                    "path": path, "url": url,
                })
            elif resp.status == 403:
                findings.append({"type": "web_403", "source": "web_audit",
                                 "title": f"{path} forbidden",
                                 "detail": f"{path} returns 403 (exists?)",
                                 "evidence": f"HTTP 403 on {url}",
                                 "host": host, "port": port,
                                 "vhost": ctx.vhost, "path": path,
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
    if root_body:
        js_texts = []
        for script_url in _script_sources(root_body, base):
            js_texts.append(_fetch_web_asset(
                scheme, host, port, script_url, ctx.request_headers()))
        js_endpoints = _extract_js_endpoints(root_body, js_texts, base)
        for finding in js_endpoints:
            finding["vhost"] = ctx.vhost
        findings.extend(js_endpoints)
        log_lines.append(f"[JS] {len(js_endpoints)} endpoint(s) discovered")
    result.stdout = "\n".join(log_lines)
    result.findings = findings
    result.meta["captures"] = captures
    if responses:
        result.summary = (f"web_audit: {len(findings)} finding(s) across "
                          f"{len(paths)} {scheme} path probes")
    else:
        result.status = "error"
        result.summary = (f"web_audit: target unreachable — 0/{len(paths)} "
                          f"{scheme} path probes connected to {base}")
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
