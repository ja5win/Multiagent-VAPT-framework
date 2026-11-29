#!/usr/bin/env bash
# Enter the pentest workstation (DMZ + authorized App-Tier foothold vantage).
set -euo pipefail
cd "$(dirname "$0")"
exec docker compose exec mf-pentest bash
