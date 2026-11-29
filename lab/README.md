# Midfield Capital test estate

Docker-based reproduction of the Midfield Capital organization described in
`/home/j4zzer/Downloads/Final Year project /Midfield_Capital_Org_Context_Documentation.md`
(three product labs of increasing difficulty, five network tiers plus a cloud
VPC). The organizational RAG corpus in `data/raw/` is generated from the same
story by `scripts/build_corpus.py` — the lab and the corpus are intended to
stay in sync.

## Topology

```
                      Internet
                         |
            +------------+-------------+
            |                          |
    10.10.10.0/24 DMZ                 (direct, no WAF)
    mf-waf-01  10.10.10.5:443         mf-quickpay-01 10.10.10.10:443
                                      (also 10.10.40.11 on DB net)
    mf-pentest 10.10.10.2 (agent)
            |
            | FW-003 :8443
    10.10.20.0/24 App Tier
    mf-waf-01 10.10.20.5   mf-neolend-api-01 10.10.20.10:8443
    mf-corebank-gw-01 10.10.20.20:8443     mf-pentest 10.10.20.2
            |
            | FW-004 :9443-9444
    10.10.30.0/24 Admin Tier
    mf-neolend-admin-01 10.10.30.10:9443
    mf-corebank-admin-01 10.10.30.20:9443
    mf-corebank-fraud-01 10.10.30.21:9444
            |
            | FW-007 :5432
    10.10.40.0/24 DB Tier
    mf-quickpay-db-01 10.10.40.10 (MySQL 8)
    mf-neolend-db-01 10.10.40.20 (PostgreSQL 15)
    mf-corebank-db-01 10.10.40.30 (PostgreSQL 15)
    mf-backup-01 10.10.40.2 (DR jobs)

    10.10.50.0/24 Mgmt Tier: mf-siem-01 10.10.50.5, mf-edr-console-01 10.10.50.10:443
    172.16.0.0/16 Cloud VPC: mf-minio-01 172.16.0.10:9000, mf-backup-01 172.16.0.20,
             mf-siem-01 172.16.0.30
```

15 containers, compose project `midfield-capital-lab`. The pentest agent
(`mf-pentest`) has two interfaces (DMZ + App Tier) and no route to Admin, DB,
Mgmt, or Cloud networks — reachability is enforced by docker network
attachment, matching the documented segmentation.

## Quick start

```bash
cd lab
./certs-gen.sh        # one-time: generates self-signed certs (host openssl)
./up.sh               # docker compose up -d (needs docker group access)
./shell.sh pentest    # shell into the agent container
./down.sh             # stop + remove the estate
```

If you do not have passwordless sudo, run docker through the group wrapper:
`sg docker -c "docker compose -p midfield-capital-lab -f lab/docker-compose.yml up -d"`.

After a host reboot, containers may be stopped: `./up.sh` brings them back.
Verify with the smoke test before starting an engagement run:

```bash
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

Expected: `SMOKE: 22 passed, 0 failed`.

## What is intentionally vulnerable

See **[VULNS.md](VULNS.md)** for the full catalog (QP-001..007, NL-001..004,
CB-001..003 plus the two open tracked tickets MF-2026-114 / MF-2026-098).
The apps are deliberately insecure: string-built SQL, no output encoding,
IDORs, static JWT secret with `.env` exposure, upload content-type gap,
SSRF with base64 evasion, network-origin-trust admin service, `.git` leaks,
legacy TLS, missing security headers.

## Services and credentials (lab only)

| Service | URL / address | Credentials |
|---------|---------------|-------------|
| QuickPay | https://10.10.10.10 (and :80) | admin/adminpass-2026, alice/alicepw, bob/bobpw, carol/carolpw |
| NeoLend API | https://10.10.20.10:8443 (WAF vhost `neolend.midfield.lab` via 10.10.10.5) | alice/neolend-alice-2026, bob/neolend-bob-2026 |
| CoreBank Gateway | https://10.10.20.20:8443 (WAF vhost `corebank.midfield.lab` via 10.10.10.5) | dave/corebank-dave-2026, erin/corebank-erin-2026 |
| CoreBank Admin | https://10.10.30.20:9443 (Admin Tier only — reach via SSRF) | none (network-origin trust) |
| WAF | https://10.10.10.5:443 | — (real OWASP CRS 4.30) |
| SIEM | 10.10.50.5 | /logs volume, `siem-alerts.jsonl` |
| EDR console | https://10.10.50.10:443 (Mgmt Tier only) | — |
| Object store | http://172.16.0.10:9000 | credentials in `lab/objectstore/store.py` |
| MySQL | 10.10.40.10:3306 | quickpay / qp_pass_2026 |
| PostgreSQL (NeoLend) | 10.10.40.20:5432 | neolend / nl_db_2026 |
| PostgreSQL (CoreBank) | 10.10.40.30:5432 | corebank / cb_db_2026 |

## WAF

`mf-waf-01` is the genuine `owasp/modsecurity-crs:nginx` image (CRS 4.30,
ModSecurity 3.0.17, 855 rules loaded, paranoia level 1, inbound anomaly
threshold 5). Vhosts are rendered from `waf/vhosts.conf.template` to
`/etc/nginx/templates/conf.d/`; `neolend.midfield.lab` → 10.10.20.10:8443,
`corebank.midfield.lab` → 10.10.20.20:8443, default → 404. QuickPay is
deliberately **not** fronted (MF-2026-114).

## Telemetry and DR

- Apps and the WAF write JSONL telemetry to the shared `applogs` volume;
  the SIEM (10.10.50.5) evaluates rules R1-SSRF, R2-upload-execute and
  R3-EDR-coverage-gap into `/logs/siem-alerts.jsonl`.
- `mf-backup-01` dumps all three databases every 900 s to the S3-compatible
  store (`dr-backups/<timestamp>/`).
- The EDR console renders the documented coverage map plus the live alert
  feed; it is reachable only from the Mgmt Tier.

## Bootstrapping details

- `certs-gen.sh` writes `lab/*/certs/` (self-signed, CN per host); the WAF
  and app images copy or mount them. Key files must be world-readable
  (`chmod 644`) because the WAF image runs as uid 101.
- The shared log volume gets a one-time `chmod 1777` from the `logs-init`
  service — the WAF container cannot create files in a root-owned volume.
- DB init scripts run once per data directory; if you change `init.sql`,
  recreate the DB container's anonymous volume (`docker compose rm -v`).
- MySQL/PostgreSQL data lives in the containers' anonymous volumes only —
  `down -v` is a clean reset (seeds re-run on next boot).

## Known lab caveats

- The object store is a minimal S3-compatible stand-in (SigV4 identity check
  only); the real MinIO image was unobtainable from the registry at build
  time.
- SIEM and EDR console are lightweight rule-engine/serving stand-ins that
  implement the documented behavior, not the commercial products.
- The `mf-pentest` container is a plain python/nmap/sqlmap toolbox; the
  VAPT pipeline runs on the host and treats the lab as its target estate.
- Host→estate routing depends on the docker bridge routes. Stale `linkdown`
  bridges on the same subnets (from deleted compose projects) can shadow the
  live routes — delete them with `sudo ip link delete br-<id>` if the
  smoke test suddenly times out.
