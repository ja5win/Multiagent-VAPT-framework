#!/usr/bin/env bash
# Generate the self-signed lab certificates (one-time; committed for
# reproducibility). Self-signed on purpose — the estate is a private lab and
# the invalid-chain TLS findings are themselves part of the test surface.
set -euo pipefail
cd "$(dirname "$0")"

gen() { # dir, cn, san
  local dir=$1 cn=$2 san=$3
  if [ -f "$dir/cert.pem" ] && [ -f "$dir/key.pem" ]; then return 0; fi
  mkdir -p "$dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" \
    -subj "/CN=$cn/O=Midfield Capital (Lab)/C=IN" \
    -addext "subjectAltName=$san" >/dev/null 2>&1
}

gen waf/certs        "mf-waf-01"            "IP:10.10.10.5,IP:10.10.20.5,DNS:neolend.midfield.lab,DNS:corebank.midfield.lab"
gen quickpay/certs   "mf-quickpay-01"       "IP:10.10.10.10,DNS:quickpay.midfield.lab"
gen neolend/certs    "mf-neolend-api-01"    "IP:10.10.20.10,DNS:neolend.midfield.lab"
gen neolend-admin/certs "mf-neolend-admin-01" "IP:10.10.30.10"
gen corebank/gw/certs   "mf-corebank-gw-01"  "IP:10.10.20.20,DNS:corebank.midfield.lab"
gen corebank/admin/certs "mf-corebank-admin-01" "IP:10.10.30.20"
gen corebank/fraud/certs "mf-corebank-fraud-01" "IP:10.10.30.21"
gen edr-console/certs "mf-edr-console-01"   "IP:10.10.50.10"

echo "lab certificates present."
