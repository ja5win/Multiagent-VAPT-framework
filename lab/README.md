# Midfield Capital Lab

A Docker reproduction of the Midfield Capital organization: 15 containers
across DMZ, App, Admin, DB, Management, and Cloud tiers. The organizational
corpus in `data/raw/` tells the same story, and the lab makes it executable.

## Topology

```text
Internet
   |
10.10.10.0/24 DMZ
  mf-waf-01 10.10.10.5:443
  mf-quickpay-01 10.10.10.10:443 (no WAF)
  mf-pentest 10.10.10.2 (agent)
   |
   | FW-003 :8443
10.10.20.0/24 App Tier
  mf-neolend-api-01 10.10.20.10:8443
  mf-corebank-gw-01 10.10.20.20:8443
  mf-waf-01 10.10.20.5
   |
   | FW-004 :9443-9444
10.10.30.0/24 Admin Tier (SSRF path only)
10.10.40.0/24 DB Tier
10.10.50.0/24 Management Tier
172.16.0.0/16 Cloud VPC
```

`mf-pentest` has only the DMZ and App-Tier interfaces. Docker network
attachment enforces the documented segmentation.

## Quick start

```bash
cd lab
./certs-gen.sh
./up.sh
./shell.sh pentest
./down.sh
```

Without passwordless sudo:

```bash
sg docker -c "docker compose -p midfield-capital-lab -f lab/docker-compose.yml up -d"
```

Verify from the pentest workstation:

```bash
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

Expected: `SMOKE: 22 passed, 0 failed`.

## Services and lab credentials

| Service | Address | Credentials |
|---|---|---|
| QuickPay | https://10.10.10.10 | `admin/adminpass-2026`, `alice/alicepw`, `bob/bobpw` |
| NeoLend API | https://10.10.20.10:8443 | `alice/neolend-alice-2026`, `bob/neolend-bob-2026` |
| CoreBank Gateway | https://10.10.20.20:8443 | `dave/corebank-dave-2026`, `erin/corebank-erin-2026` |
| CoreBank Admin | https://10.10.30.20:9443 | network-origin trust; reach via SSRF |
| WAF | https://10.10.10.5:443 | real OWASP CRS 4.30 |
| MySQL | 10.10.40.10:3306 | `quickpay / qp_pass_2026` |
| PostgreSQL | 10.10.40.20:5432 | `neolend / nl_db_2026` |
| PostgreSQL | 10.10.40.30:5432 | `corebank / cb_db_2026` |

See [VULNS.md](VULNS.md) for the planted finding catalog (QP, NL, CB plus the
open MF tickets).

## WAF

`mf-waf-01` is the genuine `owasp/modsecurity-crs:nginx` image (CRS 4.30,
paranoia level 1, inbound threshold 5). Vhosts route `neolend.midfield.lab` and
`corebank.midfield.lab` to the App Tier; the default vhost returns 404.
QuickPay is deliberately not fronted.

## Known caveats

- SIEM, EDR console, object store, and the admin panel are lightweight
  stand-ins implementing the documented behavior, not commercial products.
- MySQL/PostgreSQL data lives in anonymous volumes; `down -v` resets and
  re-seeds the estate.
- Host-to-estate routing depends on live Docker bridges. Stale `linkdown`
  bridges can shadow routes; see [troubleshooting](../docs/lab_troubleshooting.md).
