#!/usr/bin/env bash
# Enter the analyst workstation (the agent vantage point).
set -euo pipefail
cd "$(dirname "$0")"
docker compose exec midfields-pentest bash
