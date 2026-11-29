"""CoreBank Fraud-Check Service (mf-corebank-fraud-01, 10.10.30.21:9444).

Not internet-reachable; only Gateway-initiated calls allowed (network-origin
trust over the Admin Tier). Returns a deterministic risk score for a
transaction; scoring is synthetic (hash-based) plus a watchlist rule.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time

from flask import Flask, jsonify, request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
app = Flask(__name__)

WATCHLIST_ACCTS = {"ACC-2009", "ACC-2077"}  # synthetic watchlist entries


@app.before_request
def _origin_gate():
    ip = request.remote_addr or ""
    if not ip.startswith("10.10.30."):
        return jsonify(error="fraud-check service — Admin Tier origin only"), 403


@app.after_request
def _log(resp):
    try:
        with open("/logs/corebank-fraud-access.jsonl", "a") as fh:
            fh.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": "mf-corebank-fraud-01",
                "ip": request.remote_addr,
                "method": request.method,
                "path": request.full_path,
                "status": resp.status_code,
            }) + "\n")
    except Exception:
        pass
    return resp


@app.post("/score")
def score():
    body = request.get_json(silent=True) or {}
    from_acct = str(body.get("from_acct", ""))
    to_acct = str(body.get("to_acct", ""))
    try:
        amount = float(body.get("amount", 0))
    except (TypeError, ValueError):
        amount = 0.0
    digest = hashlib.sha256(f"{from_acct}|{to_acct}|{amount}".encode()).hexdigest()
    risk_score = int(digest[:4], 16) % 100
    watchlist_hit = to_acct in WATCHLIST_ACCTS
    decision = "flag" if (watchlist_hit or risk_score > 70 or amount >= 50000) else "clear"
    return jsonify(tx_id=body.get("tx_id"), risk_score=risk_score,
                   watchlist_hit=watchlist_hit, decision=decision)


@app.get("/score/healthz")
def healthz():
    return jsonify(ok=True, service="corebank-fraud", origin=request.remote_addr)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9444, threaded=True,
            ssl_context=("/app/certs/cert.pem", "/app/certs/key.pem"))
