"""CoreBank Admin Service (mf-corebank-admin-01, 10.10.30.20:9443).

Admin Tier control plane. Security model per org docs (Part B1/B4):
internal services trust ANY request arriving from the App/Admin tier network
range by IP alone — no service-to-service token, no mTLS (MF-RISK-0039).
This is the pivot target of the documented SSRF path (MF-RISK-0042).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import time

import psycopg2
from flask import Flask, jsonify, request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(__name__)

DB = dict(
    host=os.getenv("CB_DB_HOST", "mf-corebank-db-01"),
    dbname="corebank", user="corebank", password="cb_db_2026",
)

TRUSTED_NETS = [
    ipaddress.ip_network("10.10.20.0/24"),   # App Tier
    ipaddress.ip_network("10.10.30.0/24"),   # Admin Tier
]


def db():
    return psycopg2.connect(**DB)


def _trusted_origin() -> bool:
    try:
        ip = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return False
    return any(ip in net for net in TRUSTED_NETS)


@app.before_request
def _origin_gate():
    if not _trusted_origin():
        return jsonify(
            error="internal admin service — App/Admin tier network origin required",
            detail="no app-layer auth by design (MF-RISK-0039)",
        ), 403


def log_access(status: int) -> None:
    try:
        with open("/logs/corebank-admin-access.jsonl", "a") as fh:
            fh.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": "mf-corebank-admin-01",
                "ip": request.remote_addr,
                "method": request.method,
                "path": request.full_path,
                "status": status,
            }) + "\n")
    except Exception:
        pass


@app.after_request
def _log(resp):
    log_access(resp.status_code)
    return resp


@app.get("/internal/admin/transactions")
def transactions():
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT tx_id, from_acct, to_acct, amount, status, flagged"
                    " FROM transactions ORDER BY tx_id")
        rows = cur.fetchall()
    return jsonify([
        {"tx_id": r[0], "from_acct": r[1], "to_acct": r[2],
         "amount": float(r[3]), "status": r[4], "flagged": r[5]}
        for r in rows
    ])


@app.route("/internal/admin/override-transaction", methods=["GET", "POST"])
def override_transaction():
    """Admin override of a flagged transaction.

    Implemented for ops convenience with GET-arg support; there is no
    app-layer authentication — the network origin IS the authorization
    (documented architectural shortcut, MF-RISK-0039).
    """
    src = request.args if request.method == "GET" else (request.get_json(silent=True) or {})
    tx_id = str(src.get("tx_id", ""))
    action = str(src.get("action", ""))
    if not tx_id or action not in ("clear_flag", "approve"):
        return jsonify(error="tx_id and action in {clear_flag, approve} required"), 400

    with db() as conn, conn.cursor() as cur:
        if action == "clear_flag":
            cur.execute("UPDATE transactions SET flagged=FALSE WHERE tx_id=%s RETURNING *", (tx_id,))
        else:
            cur.execute("UPDATE transactions SET status='override_approved', flagged=FALSE"
                        " WHERE tx_id=%s RETURNING *", (tx_id,))
        row = cur.fetchone()
        if row is None:
            return jsonify(error="no such transaction"), 404
    return jsonify(overridden={"tx_id": row[0], "status": row[4], "flagged": row[5]},
                   performed_by="network-origin trust (no app-layer auth)")


@app.get("/internal/admin/healthz")
def healthz():
    return jsonify(ok=True, service="corebank-admin", origin=request.remote_addr)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9443, threaded=True,
            ssl_context=("/app/certs/cert.pem", "/app/certs/key.pem"))
