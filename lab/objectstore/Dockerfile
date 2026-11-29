FROM python:3.11-slim
# mf-minio-01 — Backup Store, S3-compatible (lab stand-in).
#
# The published MinIO image is not obtainable in this offline environment,
# so this service implements the S3 REST subset the backup client needs
# (bucket create/exists, put/get object, list) with SigV4 *identity* checks
# (access-key matching; signature crypto is not verified — documented lab
# simplification, see lab/README.md). Single store node, data on a volume.
WORKDIR /app
COPY store.py ./

EXPOSE 9000
CMD ["python", "store.py"]
