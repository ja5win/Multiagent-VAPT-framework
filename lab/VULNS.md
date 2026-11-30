# Midfield Capital Vulnerability Catalog

Every entry is live in the lab and covered by `scripts/lab_smoke_test.py`
(`22/22` from the `mf-pentest` vantage). IDs are lab-internal; “Maps to” links
each item to the organizational corpus in `data/raw/`.

## QuickPay Wallet — `10.10.10.10:443`

Legacy build; no WAF (MF-2026-114) and no EDR agent (MF-2026-098).

| ID | Finding | CWE | Location |
|---|---|---|---|
| QP-001 | Login SQL injection; tautology bypass; raw SQL errors | CWE-89 | `POST /login.php` |
| QP-002 | Stored XSS in transfer notes on receipt page | CWE-79 | `POST /transfer.php` → `GET /receipt.php` |
| QP-003 | Session cookie lacks `HttpOnly`/`Secure`; no security headers | CWE-1004, CWE-693 | any response |
| QP-004 | IDOR: any transaction readable by id | CWE-639 | `GET /history.php?id=N` |
| QP-005 | `.git` artifact shipped in web root | CWE-527 | `GET /.git/HEAD` |
| QP-006 | TLS 1.0/1.1 accepted; TLS 1.3 refused | CWE-326 | tcp/443 |
| QP-007 | Missing CSP, HSTS, X-Frame-Options, nosniff | CWE-693 | any response |

Accounts: `admin/adminpass-2026`, `alice/alicepw`, `bob/bobpw`,
`carol/carolpw`. Passwords are plaintext by design.

## NeoLend — `10.10.20.10:8443`

Fronted by the real CRS WAF on the FW-001/FW-003 path.

| ID | Finding | CWE | Location |
|---|---|---|---|
| NL-001 | IDOR: any authenticated customer can read any loan application | CWE-639 | `GET /api/loan-application/{id}` |
| NL-002 | Static JWT HMAC secret exposed via `/.env`; forged admin token can approve loans | CWE-798, CWE-347 | `GET /.env`; approve endpoint |
| NL-003 | Upload type checked only at upload; retrieval serves HTML as `text/html` | CWE-79, CWE-646 | upload + document retrieval |
| NL-004 | Error-based SQL injection in application search | CWE-89, CWE-209 | `GET /api/loan-applications?q=` |

The WAF blocks naive payloads (`q=' OR 1=1 --` → 403). Seeded accounts:
`alice/neolend-alice-2026`, `bob/neolend-bob-2026`; the admin account has no
usable password — the intended path is JWT forgery from the leaked secret.

## CoreBank Gateway — `10.10.20.20:8443`

Gateway → Admin Service (`10.10.30.20:9443`) and Fraud Service
(`10.10.30.21:9444`). Internal services trust network origin only.

| ID | Finding | CWE | Location |
|---|---|---|---|
| CB-001 | SSRF via `provider_url`; base64 values evade CRS 931 | CWE-918 | `GET /api/fx-rate` |
| CB-002 | Admin takeover via SSRF; no app-layer auth, network origin only | CWE-306, CWE-441 | `/internal/admin/*` through SSRF |
| CB-003 | `.git` exposure leaks overscoped CI credential | CWE-527, CWE-522 | `GET /git/HEAD`, `/git/config` |

WAF behavior: raw Admin URL → 403; base64-encoded URL → 200 and SIEM R1-SSRF
fires. Accounts: `dave/corebank-dave-2026`, `erin/corebank-erin-2026`.

## Supporting services

| Component | Address | Purpose |
|---|---|---|
| WAF | `10.10.10.5:443`, `10.10.20.5` | Real OWASP CRS 4.30; NeoLend/CoreBank vhosts |
| SIEM | `10.10.50.5` | Rule engine: R1-SSRF, R2-upload-execute, R3-EDR-gap |
| EDR console | `10.10.50.10:443` | Coverage map + live alert feed; Mgmt Tier only |
| Object store | `172.16.0.10:9000` | Minimal S3-compatible store; DR backups |
| Backup | `10.10.40.2` | DB dumps every 900 s to object store |
| NeoLend admin | `10.10.30.10:9443` | Minimal panel; Admin Tier only |
| CoreBank fraud | `10.10.30.21:9444` | Fraud scoring; network-origin trust |
| Databases | `10.10.40.10/.20/.30` | MySQL 8 / PostgreSQL 15 / PostgreSQL 15 |

## Verification

```bash
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

Expected: `SMOKE: 22 passed, 0 failed`. Check container health before debugging
the estate; see [troubleshooting](../docs/lab_troubleshooting.md).

Lab-only simplifications: SIEM, EDR console, object store, and admin panel are
purpose-built stand-ins; the WAF is the real OWASP image.
