#!/usr/bin/env bash
# Tear the lab down (volumes: hf-cache is kept; no lab data to preserve).
set -euo pipefail
cd "$(dirname "$0")"
docker compose down
