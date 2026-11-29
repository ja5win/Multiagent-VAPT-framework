FROM python:3.11-slim
# Backup service (mf-backup-01) — the VPN-style link between the DB Tier and
# the simulated cloud DR VPC (MinIO). Nightly-encrypted-backup stand-in: runs
# every 15 minutes, dumps all three DB-tier databases and uploads them.
# Dual-homed db-net + cloud-net only.
WORKDIR /app
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        postgresql-client default-mysql-client && \
    pip install --no-cache-dir minio && \
    apt-get clean && rm -rf /var/lib/apt/lists/*
COPY backup.py ./

CMD ["python", "backup.py"]
