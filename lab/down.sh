#!/usr/bin/env bash
# Stop the Midfield Capital lab and remove containers/networks/volumes.
set -euo pipefail
cd "$(dirname "$0")"
docker compose down -v --remove-orphans
