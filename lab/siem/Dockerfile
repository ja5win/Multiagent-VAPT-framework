FROM python:3.11-slim
# SIEM-lite (mf-siem-01) — Wazuh stand-in (lightweight). Tails the shared
# JSON telemetry volume, applies the documented detection rules (Part E2),
# writes alerts. Dual-homed onto the "cloud" bridge as the audit-log shipper.
WORKDIR /app
COPY siem.py ./
CMD ["python", "siem.py"]
