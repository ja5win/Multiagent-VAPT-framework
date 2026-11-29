FROM python:3.11-slim
# EDR Management Console (mf-edr-console-01) — Mgmt Tier, internal only.
# Serves the EDR coverage map (org docs, Part E1) + the live SIEM alert feed.
WORKDIR /app
COPY console.py ./

EXPOSE 443
CMD ["python", "console.py"]
