FROM python:3.11-slim
# CoreBank Fraud-Check Service (mf-corebank-fraud-01, 10.10.30.21:9444).
# Admin Tier — only Gateway-initiated calls allowed (network-origin trust).
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY certs/ /app/certs/
COPY app.py ./

EXPOSE 9444
CMD ["python", "app.py"]
