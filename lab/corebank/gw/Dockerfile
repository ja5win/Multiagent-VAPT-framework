FROM python:3.11-slim
# CoreBank Gateway (mf-corebank-gw-01) — Lab 3 / Hard tier. Flask 2.3 API
# gateway fronting internal microservices. Customer-facing JWT auth; the
# "fetch live exchange rate" feature (MF-RISK-0042) accepts an insufficiently
# validated provider URL — the documented SSRF exception into the Admin Tier.
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY certs/ /app/certs/
COPY app.py ./
COPY gitrepo/ /app/gitrepo/.git/

EXPOSE 8443
CMD ["python", "app.py"]
