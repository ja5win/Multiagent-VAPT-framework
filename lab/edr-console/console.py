"""EDR Management Console (mf-edr-console-01, 10.10.50.10:443).

Lightweight stand-in for the EDR management console: renders the documented
EDR coverage map (org docs, Part E1) plus the live alert feed produced by
mf-siem-01. Mgmt Tier only — not reachable from the DMZ/App/Admin/DB tiers.
"""
from __future__ import annotations

import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALERTS_FILE = "/logs/siem-alerts.jsonl"
CACHE = {"alerts": [], "ts": ""}


def _tail_alerts() -> None:
    while True:
        alerts = []
        try:
            with open(ALERTS_FILE) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            alerts.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except FileNotFoundError:
            pass
        CACHE["alerts"] = alerts[-100:]
        CACHE["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        time.sleep(5)


# EDR coverage map — from the organizational documentation (Part E1)
COVERAGE = [
    ("mf-waf-01", "DMZ", False, "Gap — tracked MF-2026-098"),
    ("mf-quickpay-01", "DMZ", False, "Gap — tracked MF-2026-098"),
    ("mf-neolend-api-01", "App", True, "Full coverage"),
    ("mf-corebank-gw-01", "App", True, "Full coverage"),
    ("mf-neolend-admin-01", "Admin", True, "Full coverage"),
    ("mf-corebank-admin-01", "Admin", True, "Full coverage"),
    ("mf-corebank-fraud-01", "Admin", True, "Full coverage"),
    ("mf-quickpay-db-01", "DB", True, "DB-safe mode"),
    ("mf-neolend-db-01", "DB", True, "DB-safe mode"),
    ("mf-corebank-db-01", "DB", True, "DB-safe mode"),
]

SEV_COLOR = {"info": "#8b949e", "high": "#f0883e", "critical": "#f85149"}


def page() -> str:
    rows = "".join(
        f"<tr><td>{h}</td><td>{tier}</td>"
        f"<td style=\"color:{'#3fb950' if ok else '#f85149'}\">{'agent' if ok else 'NO AGENT'}</td>"
        f"<td>{note}</td></tr>"
        for h, tier, ok, note in COVERAGE
    )
    alerts = CACHE["alerts"]
    alert_rows = "".join(
        f"<tr><td>{a.get('ts', '')}</td>"
        f"<td style=\"color:{SEV_COLOR.get(a.get('severity', ''), '#e6edf3')}\">{a.get('severity')}</td>"
        f"<td>{a.get('rule')}</td><td>{a.get('detail')}</td>"
        f"<td>{a.get('source_ip')}</td></tr>"
        for a in reversed(alerts)
    ) or "<tr><td colspan=5>no alerts recorded</td></tr>"
    return f"""<!doctype html><html><head><title>Midfield Capital — EDR Console</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;padding:2rem}}
table{{border-collapse:collapse;margin-bottom:2rem}}td,th{{border:1px solid #30363d;padding:.45rem .8rem;font-size:.9rem}}
h1{{margin-top:0}}.muted{{color:#8b949e}}</style></head><body>
<h1>🛡️ Midfield Capital — EDR management console</h1>
<h2>Coverage map (org docs Part E1)</h2>
<table><tr><th>Host</th><th>Tier</th><th>Agent</th><th>Note</th></tr>{rows}</table>
<h2>Live alert feed (mf-siem-01)</h2>
<table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Detail</th><th>Source</th></tr>{alert_rows}</table>
<p class="muted">Updated {CACHE['ts']} · Mgmt Tier only (FW-009) · console stands in for the
documented EDR management system; agents themselves run inside covered hosts.</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = page().encode()
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=_tail_alerts, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/app/certs/cert.pem", "/app/certs/key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
