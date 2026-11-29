#!/usr/bin/env bash
# Start the Midfields lab (builds images on first run).
set -euo pipefail
cd "$(dirname "$0")"
docker compose up -d --build
docker compose ps --format 'table {{.Name}}\t{{.Image}}\t{{.Status}}'
echo
echo "Workstation shell:  ./lab/shell.sh"
