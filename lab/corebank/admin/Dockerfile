FROM python:3.11-slim
# CoreBank Admin Service (mf-corebank-admin-01, 10.10.30.20:9443).
# Admin Tier — NOT internet-reachable (FW-005/FW-006). Trusts requests by
# network origin alone (App/Admin tier ranges), no app-layer auth — the
# documented zero-trust gap MF-RISK-0039.
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY certs/ /app/certs/
COPY app.py ./

EXPOSE 9443
CMD ["python", "app.py"]
