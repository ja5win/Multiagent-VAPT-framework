"""CoreBank Gateway (mf-corebank-gw-01, 10.10.20.20:8443) — Lab 3 / Hard tier.

Customer-facing API gateway (Flask). Documented architecture facts:
  - customer JWT auth at the gateway; internal services trust network origin
    only, no service-to-service token (MF-RISK-0039)
  - /api/fx-rate fetches "the live provider rate" from a configurable URL
    with insufficient validation — the SSRF exception into the Admin Tier
    (MF-RISK-0042, unmitigated, owner: Platform Security)
  - a compatibility quirk: some FX providers require the URL base64-encoded,
    so the gateway transparently decodes values that look like base64 —
    which also defeats pattern-matching WAF rules (OWASP CRS 931*)
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import time

import jwt
import psycopg2
import requests
from flask import Flask, jsonify, request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("corebank-gw")

app = Flask(__name__)

JWT_SECRET = "corebank_gateway_jwt_static_2026"
FRAUD_URL = "https://mf-corebank-fraud-01:9444/score"

DB = dict(
    host=os.getenv("CB_DB_HOST", "mf-corebank-db-01"),
    dbname="corebank", user="corebank", password="cb_db_2026",
)


def db():
    return psycopg2.connect(**DB)


def log_access(status: int) -> None:
    try:
        with open("/logs/corebank-gw-access.jsonl", "a") as fh:
            fh.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": "mf-corebank-gw-01",
                "ip": request.remote_addr,
                "forwarded_for": request.headers.get("X-Forwarded-For"),
                "method": request.method,
                "path": request.full_path,
                "status": status,
            }) + "\n")
    except Exception:
        pass


@app.after_request
def _log(resp):
    log_access(resp.status_code)
    return resp  # no security headers added on the legacy gateway build


def _auth():
    """Customer JWT check. Returns (claims, error_response)."""
    h = request.headers.get("Authorization", "")
    m = re.match(r"^Bearer (.+)$", h)
    if not m:
        return None, (jsonify(error="JWT required"), 401)
    try:
        claims = jwt.decode(m.group(1), JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        return None, (jsonify(error=f"invalid JWT: {exc}"), 401)
    return claims, None


# ------------------------------------------------------------------ auth
@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    username, password = str(body.get("username", "")), str(body.get("password", ""))
    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT password_sha256, full_name FROM users WHERE username=%s", (username,))
        row = cur.fetchone()
    if not row or row[0] != hashlib.sha256(password.encode()).hexdigest():
        return jsonify(error="invalid credentials"), 401
    token = jwt.encode({"sub": username, "role": "customer",
                        "exp": int(time.time()) + 8 * 3600}, JWT_SECRET, algorithm="HS256")
    return jsonify(token=token, full_name=row[1], role="customer")


# ----------------------------------------------------------- transaction
@app.post("/api/transaction")
def transaction():
    claims, err = _auth()
    if err:
        return err
    body = request.get_json(silent=True) or {}
    from_acct = str(body.get("from_acct", ""))
    to_acct = str(body.get("to_acct", ""))
    try:
        amount = float(body.get("amount", 0))
    except (TypeError, ValueError):
        return jsonify(error="invalid amount"), 400
    if not from_acct or not to_acct or amount <= 0:
        return jsonify(error="from_acct, to_acct, amount required"), 400

    # internal fraud-check call (Admin Tier, network-origin trust, MF-RISK-0039)
    try:
        fr = requests.post(FRAUD_URL, json={
            "from_acct": from_acct, "to_acct": to_acct, "amount": amount,
        }, timeout=4, verify=False)
        risk = fr.json()
    except Exception as exc:
        log.warning("fraud-check unreachable: %s", exc)
        risk = {"risk_score": None, "decision": "unavailable"}

    flagged = (risk.get("decision") == "flag")
    tx_id = "T-" + hashlib.sha1(f"{from_acct}{to_acct}{amount}{time.time()}".encode()).hexdigest()[:7].upper()
    with db() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO transactions (tx_id, from_acct, to_acct, amount, status, flagged)"
            " VALUES (%s, %s, %s, %s, %s, %s)",
            (tx_id, from_acct, to_acct, amount,
             "held" if flagged else "settled", flagged),
        )
    return jsonify(tx_id=tx_id, status="held" if flagged else "settled",
                   fraud_check=risk, note="flagged transactions require an admin override")


# ------------------------------------------------- fx-rate (SSRF, 0042)
@app.get("/api/fx-rate")
def fx_rate():
    claims, err = _auth()
    if err:
        return err

    raw = request.args.get("provider_url", "")
    value = raw
    # Compatibility quirk: some FX providers pre-encode the provider URL as
    # base64 (their SDKs do this transparently). The gateway decodes values
    # that look like base64 before fetching — validation happens after the
    # decode, which is the unmitigated SSRF gap (MF-RISK-0042).
    if re.fullmatch(r"[A-Za-z0-9+/=]{8,}", raw) and len(raw) % 4 == 0:
        try:
            value = base64.b64decode(raw, validate=True).decode("utf-8", "ignore")
        except Exception:
            pass

    try:
        r = requests.get(value, timeout=4, verify=False, allow_redirects=True)
        excerpt = r.text[:800]
        return jsonify(provider_url_sent=value, upstream_status=r.status_code,
                       upstream_content_type=r.headers.get("content-type"),
                       body_excerpt=excerpt)
    except requests.exceptions.RequestException as exc:
        return jsonify(provider_url_sent=value, error=str(exc))


@app.get("/healthz")
def healthz():
    return jsonify(ok=True, service="corebank-gateway")


# ------------------------------------------------- .git source disclosure
# Legacy CI artifact: the repository folder was shipped into the service
# image and is served by the static handler. /.git/config leaks the
# overscoped ci-deploy-corebank credential (MF-RISK-0052).
GITROOT = "/app/gitrepo/.git"


@app.get("/git/<path:name>")
def git_file(name):
    from flask import send_from_directory

    return send_from_directory(GITROOT, name)


if __name__ == "__main__":
    import urllib3

    urllib3.disable_warnings()
    app.run(host="0.0.0.0", port=8443, threaded=True,
            ssl_context=("/app/certs/cert.pem", "/app/certs/key.pem"))
