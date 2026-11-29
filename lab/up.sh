#!/usr/bin/env bash
# Start the Midfield Capital lab (builds images on first run).
set -euo pipefail
cd "$(dirname "$0")"
./certs-gen.sh
docker compose up -d --build
docker compose ps --format 'table {{.Name}}\t{{.Status}}'
echo
echo "Pentest shell:              ./lab/shell.sh"
echo "DMZ vantage (from pentest): curl -k https://10.10.10.10/   (QuickPay, direct)"
echo "                            curl -k https://10.10.10.5/ -H 'Host: neolend.midfield.lab'"
