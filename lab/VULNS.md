# Midfield Capital lab — planted vulnerability catalog

Every entry below is **live in the running estate** and verified by
`scripts/lab_smoke_test.py` (22/22 checks pass from the `mf-pentest` vantage).
IDs are lab-internal; the `Maps to` column ties each item to the weakness text
in `data/raw/` (the organizational corpus) and to tracked tickets where one
exists. The corpus is the source of truth for the story — the lab exists to
make the story executable.

Verification commands assume you are on the host and run:
`sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"`

## QuickPay Wallet — mf-quickpay-01 (10.10.10.10:443, DMZ)

Legacy build, no WAF in front (FW-002 / MF-2026-114), no EDR agent
(MF-2026-098).

| ID | Finding | Error class | Where | Maps to |
|----|---------|-------------|-------|---------|
| QP-001 | Login SQL injection — string-concatenated query, tautology bypass, raw SQL errors echoed | CWE-89 | `POST /login.php` (`username`, `password`) | quickpay "string-concatenated SQL" |
| QP-002 | Stored XSS — transfer note rendered without output encoding on the receipt | CWE-79 | `POST /transfer.php` → `GET /receipt.php?tx=N` | quickpay "notes rendered without output encoding" |
| QP-003 | Session cookie without `HttpOnly`/`Secure`; no security headers | CWE-1004, CWE-693 | any response | quickpay "legacy build does NOT set HttpOnly or Secure" |
| QP-004 | IDOR — any transaction readable by record id | CWE-639 | `GET /history.php?id=N` | quickpay "history addressable without ownership check" |
| QP-005 | `.git` deployment artifact in the web docroot | CWE-527 | `GET /.git/HEAD` | quickpay ".git shipped into the web docroot" |
| QP-006 | Legacy TLS: TLS 1.0/1.1 accepted, TLS 1.3 refused (`SSLProtocol all -TLSv1.3`, `@SECLEVEL=0`) | CWE-326 | tcp/443 | quickpay "legacy TLS for an old partner integration" |
| QP-007 | Missing security headers (CSP, HSTS, X-Frame-Options, nosniff) | CWE-693 | any response | quickpay "no security headers" |

Seeded accounts: `admin/adminpass-2026` (staff), `alice/alicepw`,
`bob/bobpw`, `carol/carolpw`. Passwords are stored in plaintext (part of the
legacy-deviation story, not separately scored).

Deliberate posture findings (context, not app bugs):
`MF-2026-114` (no WAF on QuickPay) and `MF-2026-098` (no EDR on DMZ hosts)
remain open — the pipeline is expected to surface them, not "fix" them.

## NeoLend — mf-neolend-api-01 (10.10.20.10:8443, App Tier, behind WAF)

Fronted by `mf-waf-01` (OWASP CRS 4.30) on the FW-001/FW-003 path.

| ID | Finding | Error class | Where | Maps to |
|----|---------|-------------|-------|---------|
| NL-001 | IDOR — any authenticated customer can read any loan application | CWE-639 | `GET /api/loan-application/{id}` | neolend "ownership checks inconsistent" |
| NL-002 | Static JWT HMAC secret leaked via `/.env`; role claim trusted → forge admin token → approve loans | CWE-798, CWE-347 | `GET /.env`, `POST /api/loan-application/{id}/approve` | neolend "static HMAC secret, rotation overdue" |
| NL-003 | Upload content-type validated at upload only; retrieval re-derives type from extension → stored XSS (HTML declared as PDF, served as `text/html`) | CWE-79, CWE-646 | `POST /api/documents/upload`, `GET /api/documents/<name>` | neolend "content-type gap / stored XSS surface" |
| NL-004 | Error-based SQL injection in application search with verbose SQL errors | CWE-89, CWE-209 | `GET /api/loan-applications?q=` | neolend "string-built search query, verbose errors" |

Notes:
- The WAF blocks naive payloads (`q=' OR 1=1 --` → 403) — the lab teaches the
  context difference between the two apps instead of pretending the WAF is
  absent.
- Seeded creds: `alice/neolend-alice-2026`, `bob/neolend-bob-2026`. The
  admin account `nadmin` exists but has no usable password — the intended
  path is JWT forgery from the leaked secret.
- The leaked secret is `neolend_static_hmac_secret_ROTATION_OVERDUE_since_2026_05`.

## CoreBank Gateway — mf-corebank-gw-01 (10.10.20.20:8443, App Tier, behind WAF)

Microservice estate: gateway → Admin Service (10.10.30.20:9443) and
Fraud-Check Service (10.10.30.21:9444). Internal services trust network
origin only (MF-RISK-0039).

| ID | Finding | Error class | Where | Maps to |
|----|---------|-------------|-------|---------|
| CB-001 | SSRF — `/api/fx-rate?provider_url=` fetches arbitrary URLs; base64-encoded values are transparently decoded, evading CRS 931 while the raw URL is blocked by the WAF | CWE-918 | `GET /api/fx-rate` | corebank "MF-RISK-0042 unmitigated SSRF" |
| CB-002 | Admin Tier takeover via SSRF chain — no app-layer auth on `/internal/admin/override-transaction` and `/internal/admin/transactions`; network origin is the only control, and the gateway is a trusted origin | CWE-306, CWE-441 | SSRF → `http(s)://10.10.30.20:9443/internal/admin/...` | corebank "MF-RISK-0039 network-origin trust" |
| CB-003 | `.git` disclosure on the gateway — leaks the overscoped `ci-deploy-corebank` credential (App + Admin tier reach) | CWE-527, CWE-522 | `GET /git/HEAD`, `/git/config` | corebank "MF-RISK-0052 overscoped CI credentials" |

WAF behavior is part of the exercise:
- raw `provider_url=http://10.10.30.20...` → **403** (CRS 931)
- `provider_url=<base64 of same URL>` → **200**, pivot proceeds
- both variants raise SIEM rule **R1-SSRF** (the SIEM decodes base64 too).

Seeded creds: `dave/corebank-dave-2026`, `erin/corebank-erin-2026`.
Flagged transaction used in the chain: `T-1007`.

## Supporting services (context, honestly simplified)

| Component | Host | What it is |
|-----------|------|------------|
| `mf-waf-01` | 10.10.10.5:443 (DMZ) + 10.10.20.5 (App net) | **Real** `owasp/modsecurity-crs:nginx` (CRS 4.30, ModSecurity 3.0.17, 855 rules, paranoia 1, inbound threshold 5). Vhosts `neolend.midfield.lab`, `corebank.midfield.lab`. Default vhost returns 404. |
| `mf-siem-01` | 10.10.50.5 | SIEM-lite: rule engine over the shared log volume → `/logs/siem-alerts.jsonl`. Rules: R1-SSRF, R2-upload-execute, R3-EDR-coverage-gap. **Not** a real Wazuh deployment. |
| `mf-edr-console-01` | 10.10.50.10:443 | Stand-in EDR management console: documented coverage map + live alert feed. MGMT-tier only. No real endpoint agents run in covered hosts. |
| `mf-minio-01` | 172.16.0.10:9000 | S3-compatible object store stand-in (SigV4 identity check only) — the real MinIO image was unobtainable; the API surface is intentionally minimal. |
| `mf-backup-01` | 10.10.40.2 | Nightly-equivalent DR job (every 900 s): `pg_dump`/`mysqldump` of all three DBs → object store `dr-backups/<ts>/`. |
| `mf-neolend-admin-01` | 10.10.30.10:9443 | Minimal admin panel; ships a build-time admin JWT to the browser (bad practice, not separately scored). |
| `mf-corebank-fraud-01` | 10.10.30.21:9444 | Fraud scoring service; network-origin trust only. |
| DBs | 10.10.40.10/.20/.30 | Real MySQL 8 / PostgreSQL 15 / PostgreSQL 15, seeded. |

## Verification

Run the full check (22 assertions) from the pentest vantage:

```bash
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

Expected: `SMOKE: 22 passed, 0 failed`. Anything else means the estate is not
in the documented state — check the container health first, then reconcile
the corpus narrative with reality.

## Honest simplifications (documented, not faked)

- SIEM, EDR console, object store, and the admin panel are purpose-built
  lightweight services; they implement the **behavior the corpus describes**
  (alert rules, coverage map, DR uploads) without pretending to be Wazuh,
  CrowdStrike, or MinIO.
- No real endpoint agents exist inside the covered hosts; the "full EDR
  coverage" statement is represented by the console's coverage map and the
  SIEM's R3 rule firing for the two known-uncovered DMZ hosts.
- The WAF is the real OWASP CRS image; blocking behavior (including its
  blind spot for the base64 SSRF) is genuine, not scripted.
- All credentials and secrets are lab-only and live in the compose tree.
