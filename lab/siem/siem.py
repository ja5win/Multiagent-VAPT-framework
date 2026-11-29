"""SIEM-lite (mf-siem-01) — lightweight Wazuh stand-in.

Watches /logs/*.jsonl telemetry from the estate and applies the documented
detection rules (org docs, Part E2):

  unexpected-child-process ........ (not observable in the pragmatic build —
                                    documented as a known limitation)
  unusual-outbound-connection ..... approximated by rule R1: SSRF-shaped
                                    requests against the CoreBank Gateway
                                    (MF-RISK-0042)
  file-write-then-execute ......... approximated by rule R2: retrieval of an
                                    uploaded document whose extension implies
                                    executable content (NeoLend upload gap)
  DMZ visibility gap .............. rule R3 annotates events from hosts
                                    without EDR coverage (MF-2026-098)

Alerts land in /logs/siem-alerts.jsonl (the EDR console reads the same file).
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import time
from urllib.parse import parse_qs, urlparse

logging.basicConfig(level=logging.INFO, stream=__import__("sys").stdout,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("siem")

LOG_DIR = "/logs"
STATE_FILE = os.path.join(LOG_DIR, ".siem-state.json")
ALERTS_FILE = os.path.join(LOG_DIR, "siem-alerts.jsonl")

# R1: SSRF attempt — provider_url (raw or base64) pointing at an internal target
FX_PATH = re.compile(r"^/api/fx-rate(\?|$)")
INTERNAL_RE = re.compile(r"https?://(10\.10\.\d+\.\d+|172\.16\.[\d.]+|mf-corebank-admin|mf-corebank-fraud|mf-minio)", re.I)
# R2: uploaded document with executable content extension being retrieved
EXEC_DOC = re.compile(r"^/api/documents/[^/?]*\.(html?|svg|xhtml)(\?|$)", re.I)
# R3: telemetry from EDR-uncovered hosts
NO_EDR_HOSTS = {"mf-quickpay-01", "mf-waf-01"}


def _load_state() -> dict:
    try:
        with open(STATE_FILE) as fh:
            return json.load(fh)
    except Exception:
        return {}


def _save_state(state: dict) -> None:
    try:
        with open(STATE_FILE, "w") as fh:
            json.dump(state, fh)
    except Exception:
        pass


def _decode_provider(raw: str) -> str:
    val = raw
    if re.fullmatch(r"[A-Za-z0-9+/=]{8,}", raw or "") and len(raw) % 4 == 0:
        try:
            val = base64.b64decode(raw, validate=True).decode("utf-8", "ignore")
        except Exception:
            pass
    return val


def evaluate(ev: dict) -> list[dict]:
    alerts = []
    host = str(ev.get("host", ""))
    path = str(ev.get("path", ""))
    method = str(ev.get("method", ""))
    ip = str(ev.get("ip") or ev.get("forwarded_for") or "")

    # R1 — SSRF attempt against CoreBank Gateway (incl. base64 obfuscation)
    if host in ("mf-corebank-gw-01", "mf-waf-01") and FX_PATH.search(path):
        qs = parse_qs(urlparse("?" + path.split("?", 1)[1] if "?" in path else path).query)
        provider = (qs.get("provider_url") or [""])[0]
        decoded = _decode_provider(provider)
        if provider and (INTERNAL_RE.search(provider) or INTERNAL_RE.search(decoded)):
            alerts.append({
                "rule": "unusual-outbound-connection (R1-SSRF)",
                "severity": "high",
                "detail": f"SSRF-shaped provider_url against CoreBank Gateway: {decoded!r}"
                          " (MF-RISK-0042; EDR-covered host — detectable in progress)",
                "source_ip": ip,
            })

    # R2 — upload-then-execute pattern (NeoLend document gap)
    if host in ("mf-neolend-api-01", "mf-waf-01") and method == "GET" and EXEC_DOC.search(path):
        alerts.append({
            "rule": "file-write-to-upload-directory-then-execute (R2)",
            "severity": "critical",
            "detail": f"retrieval of uploaded executable-content document: {path}"
                      " (NeoLend upload content-type gap)",
            "source_ip": ip,
        })

    # R3 — DMZ visibility gap annotation
    if host in NO_EDR_HOSTS:
        alerts.append({
            "rule": "edr-coverage-gap (R3)",
            "severity": "info",
            "detail": f"event from {host}: no EDR agent coverage (MF-2026-098) —"
                      " this activity is not attributable in depth",
            "source_ip": ip,
        })

    return alerts


def main() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)
    state = _load_state()
    log.info("SIEM-lite online; watching %s", LOG_DIR)

    while True:
        try:
            for name in sorted(os.listdir(LOG_DIR)):
                if not name.endswith(".jsonl") or name == "siem-alerts.jsonl":
                    continue
                full = os.path.join(LOG_DIR, name)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                off = state.get(name, 0)
                if off > size:            # truncated/rotated
                    off = 0
                if size == off:
                    continue
                with open(full, "rb") as fh:
                    fh.seek(off)
                    chunk = fh.read()
                state[name] = size
                for line in chunk.decode("utf-8", "ignore").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    for alert in evaluate(ev):
                        alert.update({"ts": ev.get("ts") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                      "event_host": ev.get("host"),
                                      "event_path": ev.get("path")})
                        try:
                            with open(ALERTS_FILE, "a") as out:
                                out.write(json.dumps(alert) + "\n")
                        except Exception:
                            pass
            _save_state(state)
        except Exception as exc:
            log.warning("siem loop error: %s", exc)
        time.sleep(4)


if __name__ == "__main__":
    main()
