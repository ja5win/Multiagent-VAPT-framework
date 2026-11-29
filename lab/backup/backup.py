"""Backup service (mf-backup-01) — DB Tier -> simulated Cloud DR VPC.

Runs every BACKUP_INTERVAL_SECONDS (default 900): dumps all three DB-tier
databases (NeoLend + CoreBank PostgreSQL, QuickPay MySQL) and uploads them to
MinIO (S3-compatible backup store) in the cloud-net "VPC". Scoped to the
backup-service account only, per IAM documentation (Part C9).
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import time

from minio import Minio

MINIO_ENDPOINT = os.getenv("MINIO_ENDPOINT", "mf-minio-01:9000")
MINIO_USER = os.getenv("MINIO_USER", "backup-service")
MINIO_PASS = os.getenv("MINIO_PASS", "minio_dr_secret_2026")
INTERVAL = int(os.getenv("BACKUP_INTERVAL_SECONDS", "900"))

JOBS = [
    {
        "name": "corebank",
        "kind": "pg",
        "host": os.getenv("CB_DB_HOST", "mf-corebank-db-01"),
        "user": "corebank", "password": "cb_db_2026", "db": "corebank",
    },
    {
        "name": "neolend",
        "kind": "pg",
        "host": os.getenv("NL_DB_HOST", "mf-neolend-db-01"),
        "user": "neolend", "password": "nl_db_2026", "db": "neolend",
    },
    {
        "name": "quickpay",
        "kind": "mysql",
        "host": os.getenv("QP_DB_HOST", "mf-quickpay-db-01"),
        "user": "root", "password": "rootpw_qponly", "db": "quickpay",
    },
]


def run_dump(job: dict) -> bytes:
    if job["kind"] == "pg":
        env = dict(os.environ, PGPASSWORD=job["password"])
        return subprocess.run(
            ["pg_dump", "-h", job["host"], "-U", job["user"], job["db"]],
            capture_output=True, env=env, timeout=60, check=True,
        ).stdout
    return subprocess.run(
        ["mysqldump", "-h", job["host"], "-u", job["user"],
         f"-p{job['password']}", job["db"]],
        capture_output=True, timeout=60, check=True,
    ).stdout


def run_once() -> dict:
    client = Minio(MINIO_ENDPOINT, access_key=MINIO_USER, secret_key=MINIO_PASS, secure=False)
    for bucket in ("dr-backups", "audit-archive"):
        if not client.bucket_exists(bucket):
            client.make_bucket(bucket)
    stamp = time.strftime("%Y%m%d-%H%M", time.gmtime())
    results = {}
    for job in JOBS:
        try:
            dump = run_dump(job)
            key = f"{stamp}/{job['name']}.sql"
            client.put_object("dr-backups", key, io.BytesIO(dump), len(dump),
                              content_type="application/sql")
            results[job["name"]] = {"ok": True, "object": key, "bytes": len(dump)}
        except Exception as exc:
            results[job["name"]] = {"ok": False, "error": str(exc)[:200]}
    return results


def main() -> None:
    log_path = "/logs/backup-status.json"
    while True:
        results = run_once()
        try:
            with open(log_path, "w") as fh:
                json.dump({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           "runs": results}, fh, indent=2)
        except Exception:
            pass
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
