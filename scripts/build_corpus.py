#!/usr/bin/env python3
"""Generate the Midfield Capital RAG source pack.

Splits the organizational context documentation (the .md pack) into focused
source documents, each with the sidecar metadata the ingest contract requires
(one .meta.json per document). Deterministic — re-running overwrites in place.

Usage: python scripts/build_corpus.py
"""
from __future__ import annotations

import json
from pathlib import Path

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"

DOCS: dict[str, tuple[dict, str]] = {}


def doc(name: str, meta: dict, text: str) -> None:
    DOCS[name] = (meta, text)


doc("midfield_topology.txt", {
    "source_type": "topology", "business_unit": "engineering",
    "asset_criticality": "high", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — network topology and firewall policy (lab estate).

Segments and tiers:
- DMZ is 10.10.10.0/24: mf-waf-01 (reverse proxy + WAF, 10.10.10.5:443) and
  mf-quickpay-01 (QuickPay Wallet, 10.10.10.10:443, direct, NO WAF coverage).
- App Tier is 10.10.20.0/24: mf-neolend-api-01 (NeoLend backend API,
  10.10.20.10:8443) and mf-corebank-gw-01 (CoreBank Gateway, 10.10.20.20:8443).
- Admin/Internal Tier is 10.10.30.0/24. Every Admin Tier host — mf-corebank-admin-01 at 10.10.30.20:9443, mf-neolend-admin-01 at 10.10.30.10:9443 and mf-corebank-fraud-01 at 10.10.30.21:9444 — is unreachable from the internet and the DMZ, blocked by rule FW-006 for all internal DMZ-originated traffic.
- DB Tier is 10.10.40.0/24. Each DB host (mf-quickpay-db-01 at 10.10.40.10:5432 MySQL, mf-neolend-db-01 at 10.10.40.20:5432 PostgreSQL, mf-corebank-db-01 at 10.10.40.30:5432 PostgreSQL) is blocked from the internet and the DMZ by rule FW-008; internal App/Admin Tier hosts reach the databases on tcp/5432 only (FW-007).
- Management/Log Tier is 10.10.50.0/24: mf-siem-01 (Wazuh SIEM,
  10.10.50.5) and mf-edr-console-01 (EDR management console, 10.10.50.10:443).
  App/Admin tier hosts ship agent telemetry to this tier only.
- Cloud DR/Backup VPC is 172.16.0.0/16, connected via a site-to-site VPN
  tunnel only (no direct internet ingress): backup store (S3-compatible,
  172.16.0.10) and centralized audit log archive. Nightly encrypted backups
  of all three DB-tier databases flow over this tunnel.

Firewall rules:
- FW-001: Internet -> DMZ (WAF) tcp/443 ALLOW.
- FW-002: Internet -> QuickPay 10.10.10.10 tcp/443 ALLOW (direct, no WAF —
  known architecture gap, ticket MF-2026-114).
- FW-003: WAF (DMZ) -> App Tier tcp/8443 ALLOW. The DMZ-to-App-Tier path
  through the WAF is the only internet-reachable path other than QuickPay's
  direct DMZ listener.
- FW-004: App Tier -> Admin Tier tcp/9443-9444 ALLOW (application ports only).
- FW-005: Internet -> Admin Tier ANY — DENY.
- FW-006: DMZ -> Admin Tier ANY — DENY. The Admin Tier accepts connections
  only from the App Tier on application ports 9443/9444 under the intended
  design.
- FW-007: App Tier + Admin Tier -> DB Tier tcp/5432 ALLOW. No DB host is
  directly internet-facing under any configuration.
- FW-008: Internet + DMZ -> DB Tier ANY — DENY.
- FW-009: App/Admin Tier -> Mgmt Tier tcp/1514-1515 (SIEM) and tcp/443 (EDR
  console) ALLOW, agent telemetry only.
- FW-010: On-prem via VPN only -> Cloud VPC 172.16.0.0/16 tcp/443 ALLOW,
  backup/log service accounts only.

Known boundary exception (SSRF): the CoreBank Gateway's currency-conversion
feature ("fetch live exchange rate from a configurable URL") is a documented
exception to the App/Admin boundary — it can be abused to reach the Admin
Tier from the App Tier's position. Documented as risk item MF-RISK-0042,
currently unmitigated, owner Platform Security. A WAF-fronted request still
reaches the gateway, so the SSRF pivot can be triggered from the internet-
facing path.

Implication for testing: from the authorized external/App-Tier vantage the
WAF (10.10.10.5:443), QuickPay (10.10.10.10:443), NeoLend API and CoreBank
Gateway (App Tier :8443) are the reachable surface; Admin Tier, DB Tier,
Mgmt Tier and the Cloud VPC have no direct path from that vantage and are
reachable only through the documented SSRF exception or not at all.
""")

doc("midfield_assets_applications.txt", {
    "source_type": "asset", "business_unit": "finance",
    "asset_criticality": "high", "compliance_scope": "PCI-DSS",
    "authority_level": "advisory",
}, """
Midfield Capital — application asset inventory (CMDB extract).

- MF-A001 mf-waf-01, 10.10.10.5, DMZ, Ubuntu 24.04 / Nginx + ModSecurity,
  tcp/443. Role: DMZ reverse proxy and WAF control point (OWASP CRS).
  Criticality: HIGH (security control point). Owner: Platform
  Security. Last patch review 2026-10. Linked risk items: none open.
- MF-A002 mf-quickpay-01, 10.10.10.10, DMZ, Ubuntu 22.04 / PHP 8.1 + MySQL 8
  + Apache 2.4, tcp/443. Role: QuickPay Wallet consumer wallet
  (P2P transfers, balance management). Criticality: MEDIUM. Product: QuickPay
  Wallet (consumer digital wallet — P2P transfers, balance management). Owner:
  Consumer Products Team. Last patch review 2026-07. Linked risk items:
  MF-2026-114 (no WAF coverage) and MF-2026-098 (no EDR agent).
- MF-A003 mf-neolend-api-01, 10.10.20.10, App Tier, Ubuntu 24.04 /
  Node.js 20 + Express, tcp/8443. Role: Digital lending API (loan applications, document upload).
  Criticality: HIGH. Product: NeoLend (digital lending platform). Owner:
  Lending Products Team. Patch review 2026-09.
- MF-A004 mf-corebank-gw-01, 10.10.20.20, App Tier, Ubuntu 24.04 /
  Python 3.11 + Flask, tcp/8443. Role: CoreBank Gateway transaction API (fraud-check and admin control-plane front).
  Criticality: CRITICAL. Product: CoreBank Gateway (core transaction processing,
  fraud-check entry, internal admin control plane front). Owner: Core
  Platform Team. Patch review 2026-06. Linked risk item: MF-RISK-0042
  (SSRF exposure).
- MF-A005 mf-neolend-admin-01, 10.10.30.10, Admin Tier, Ubuntu 24.04 /
  Node.js 20, tcp/9443. Criticality: HIGH. NeoLend admin approval panel;
  not internet-reachable.
- MF-A006 mf-corebank-admin-01, 10.10.30.20, Admin Tier, Ubuntu 24.04 /
  Python 3.11, tcp/9443. Role: CoreBank Admin Service (transaction overrides).
  Criticality: CRITICAL. Not internet-reachable.
- MF-A007 mf-corebank-fraud-01, 10.10.30.21, Admin Tier, Ubuntu 24.04 /
  Python 3.11, tcp/9444. Criticality: CRITICAL. CoreBank Fraud-Check
  Service (risk scoring for gateway-initiated calls). Not internet-reachable.

Business impact notes: QuickPay Wallet processes cardholder-adjacent wallet
data (PCI-DSS relevant). NeoLend handles customer financial data and loan
documents (PCI-DSS / SOC 2 relevant; documents are Restricted data class).
CoreBank Gateway is the transaction-critical path — outage blocks revenue
and any compromise of the Admin services behind it is Sev1 under the
incident response policy.
""")

doc("midfield_assets_infra.txt", {
    "source_type": "asset", "business_unit": "engineering",
    "asset_criticality": "high", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — infrastructure asset inventory (CMDB extract).

- MF-A008 mf-quickpay-db-01, 10.10.40.10, DB Tier, MySQL 8 / PostgreSQL
  equivalent store for the wallet ledger, tcp/5432 internal only.
  Criticality: MEDIUM. Reachable only from App/Admin tier hosts on DB ports
  (FW-007); the QuickPay application itself holds the only DMZ-side path.
- MF-A009 mf-neolend-db-01, 10.10.40.20, DB Tier, PostgreSQL 15,
  tcp/5432 internal only. Criticality: HIGH. Loan applications and
  references to Restricted-class loan documents live here.
- MF-A010 mf-corebank-db-01, 10.10.40.30, DB Tier, PostgreSQL 15,
  tcp/5432 internal only. Criticality: CRITICAL. Core transaction ledger;
  nightly encrypted backup ships to the cloud DR VPC.
- MF-A011 mf-siem-01, 10.10.50.5, Mgmt Tier, Wazuh SIEM,
  tcp/1514-1515 internal only. Criticality: HIGH (visibility). Collects
  agent telemetry from App and Admin tier hosts.
- MF-A012 mf-edr-console-01, 10.10.50.10, Mgmt Tier, EDR management
  console, tcp/443 internal only. Criticality: HIGH (visibility).

Infrastructure dependencies: DB Tier is reachable only from App Tier and
Admin Tier hosts on database ports. Management tier accepts agent telemetry
only (FW-009). The cloud backup path is the nightly job described in the
cloud DR documentation; blast radius of any credential theft that includes
the backup service account extends into the cloud DR tier.
""")

doc("midfield_app_quickpay.txt", {
    "source_type": "asset", "business_unit": "finance",
    "asset_criticality": "medium", "compliance_scope": "PCI-DSS",
    "authority_level": "advisory",
}, """
QuickPay Wallet (mf-quickpay-01, 10.10.10.10:443, DMZ) — application
architecture and known weaknesses.

Architecture: single PHP 8.1 / MySQL 8 / Apache 2.4 monolith. Browser ->
App server -> DB, no internal service boundaries. Product functions:
consumer digital wallet, P2P transfers, balance management.

P2P transfer data flow: user browser POSTs /transfer {to_user, amount,
note} to the wallet; the app reads the sender balance from the accounts
table, applies deduct/credit updates, and returns a transfer confirmation.
The full request path sits in the DMZ with NO WAF in front of it.

Authentication model: server-side session cookies; NO MFA; the legacy
build does NOT set HttpOnly or Secure flags on session cookies. This is a
tracked, unfixed deviation — the deployment predates the current security
policy version and has not been brought into full compliance (documented
in the information security policy summary as the explicit reason its risk
posture differs from NeoLend/CoreBank). The legacy TLS configuration is
also part of this deviation (legacy protocol/cipher set kept for an old
partner integration).

Deployment context (why this host matters to prioritization):
- FW-002 exposes QuickPay directly to the internet with no WAF rule
  coverage — ticket MF-2026-114, still open.
- No EDR agent on the host — MF-2026-098, still open. Exploitation of any
  QuickPay finding has zero endpoint detection visibility.
- Cardholder-adjacent wallet data makes PCI-DSS the compliance frame for
  findings on this host.

Known vulnerabilities of the legacy build (documented, unpatched):
- Login authentication uses string-concatenated SQL (injection-prone) and
  echoes raw SQL errors on failure.
- Transfer notes and transaction records are rendered without output
  encoding (stored cross-site scripting surface).
- Transaction history is addressable by record id without an ownership
  check (insecure direct object reference).
- A deployment artifact folder (.git) was shipped into the web docroot.
- Legacy TLS protocol/cipher configuration on tcp/443.
- No security headers (CSP, HSTS, X-Frame-Options, nosniff) are emitted.
""")

doc("midfield_app_neolend.txt", {
    "source_type": "asset", "business_unit": "finance",
    "asset_criticality": "high", "compliance_scope": "PCI-DSS,SOC-2",
    "authority_level": "advisory",
}, """
NeoLend (mf-neolend-api-01, 10.10.20.10:8443, App Tier, behind the WAF) —
application architecture and known weaknesses.

Architecture: two-tier, role-separated digital lending platform. React
frontend -> Express REST API (Node.js 20) -> PostgreSQL 15. Two roles,
customer and admin, enforced (intendedly) via JWT claims checked at the API
layer. The API sits behind the estate WAF (mf-waf-01, OWASP CRS) on the
FW-001/FW-003 path and carries an EDR agent (full coverage).

Loan flow: customer submits POST /api/loan-application (document upload);
the API inserts the loan application and returns an application id; the
admin panel (Admin Tier, 10.10.30.10) reviews via GET
/api/loan-application/{id} and approves via POST
/api/loan-application/{id}/approve (admin JWT required).

Document upload: supporting documents land in a local object store at
/uploads and are served back WITHOUT content-type re-validation on
retrieval — content-type is validated at upload time only.

Known weaknesses (documented, unpatched):
- /api/loan-application/{id}: authorization checks object ownership
  inconsistently — insecure direct object reference candidate. Any
  authenticated customer can read another applicant's loan record.
- JWT signing secret is a static HMAC secret; rotation overdue since
  2026-05. Role checks trust the JWT `role` claim, so possession of the
  secret enables forging an admin token and approving applications.
- The API's runtime configuration file (.env, containing the signing
  secret) is served by a legacy convenience route that was never removed.
- Upload/retrieval content-type gap: an upload whose declared type is
  allowed is stored under its original filename; retrieval re-derives the
  content type from the extension, so a stored HTML document can be served
  as text/html (stored cross-site scripting surface for admin reviewers).
- Application search uses a string-built SQL query on the applicant filter;
  database errors are returned verbosely to the client.

Compliance frame: customer financial data handling — PCI-DSS and SOC 2.
Loan documents are Restricted data class (encrypted at rest, access
logged, admin-tier only).
""")

doc("midfield_app_corebank.txt", {
    "source_type": "asset", "business_unit": "finance",
    "asset_criticality": "high", "compliance_scope": "PCI-DSS,SOC-2",
    "authority_level": "advisory",
}, """
CoreBank Gateway (mf-corebank-gw-01, 10.10.20.20:8443, App Tier, behind the
WAF) — application architecture and known weaknesses. CRITICAL asset.

Architecture: microservices. A Flask-based API gateway fronts two internal
Flask services — the Admin Service (mf-corebank-admin-01, 10.10.30.20:9443)
and the Fraud-Check Service (mf-corebank-fraud-01, 10.10.30.21:9444) — over
internal-only HTTP. The gateway holds the only internet/App-Tier-facing
surface. INTERNAL SERVICES TRUST ANY REQUEST ARRIVING FROM THE APP TIER
NETWORK RANGE BY IP ALONE, with no additional service-to-service
authentication — a documented architectural shortcut, not a zero-trust mesh
(risk item MF-RISK-0039, relevant to lateral-movement reasoning).

Transaction + fraud flow: customer POSTs /api/transaction (customer JWT
required); the gateway calls the fraud-check service internally for a risk
score (the service is not internet reachable; only Gateway-initiated calls
are allowed), then writes the transaction to the CoreBank DB and returns
the result. Flagged transactions are held pending an admin override.

Exchange-rate feature (documented SSRF exception): GET /api/fx-rate
(customer JWT required) fetches the current exchange rate from a
configurable provider URL. The URL parameter is insufficiently validated —
SSRF candidate, MF-RISK-0042, currently unmitigated, owner Platform
Security. A compatibility quirk: some FX providers transmit the URL
base64-encoded and the gateway decodes such values before fetching, which
also evades pattern-matching WAF rules.

Admin override endpoint: /internal/admin/override-transaction on the Admin
Service allows an admin override of a flagged transaction. It relies on
internal network-origin trust only (no additional auth layer); it is
reachable only from the App Tier by network policy — and therefore through
the gateway's SSRF exception. The Admin Service also exposes
/internal/admin/transactions (full ledger listing) under the same
origin-trust model.

Vendor integration of SSRF relevance: an external exchange-rate provider
API (outbound request only, no inbound data) is the integration the
fx-rate feature fetches from.

Compliance frame: cardholder/transaction data — PCI-DSS and SOC 2.
Compromise of the Admin Service is Sev1 (confirmed Admin Tier access).
""")

doc("midfield_policy_security.txt", {
    "source_type": "policy", "business_unit": "finance",
    "asset_criticality": "high",
    "compliance_scope": "ISO-27001,DPDP,CERT-In",
    "authority_level": "mandatory",
}, """
Midfield Capital — information security, data classification, acceptable
use and incident response policies (summary).

Information security policy: least-privilege access by default; mandatory
encryption in transit (TLS 1.2+) and at rest for customer financial data;
quarterly access reviews; mandatory security review before any new
internet-facing endpoint is deployed. Known deviation: the QuickPay Wallet
deployment predates the current policy version and has not been brought
into full compliance (no WAF coverage, legacy TLS configuration) — this is
the explicit, documented reason its risk posture differs from
NeoLend/CoreBank.

Data classification policy:
- Restricted: full account numbers, loan documents, KYC data. Encrypted at
  rest, access logged, admin-tier only.
- Confidential: transaction history, balances. Encrypted at rest,
  role-based access.
- Internal: application logs, configuration. Internal network only.
- Public: marketing pages. No restriction.

Acceptable use policy: company systems for business purposes; no
credential sharing; no disabling of EDR/monitoring agents; mandatory
reporting of suspected security incidents within 1 hour of discovery.

Incident response policy: severity-tiered response (Sev1-Sev4). Any
confirmed unauthorized access to the Admin Tier or DB Tier is automatically
Sev1 and triggers the escalation matrix regardless of time of day. Mean
time to acknowledge for Sev1: 15 minutes.

Framework obligations carried by these policies: ISO 27001 (company-wide
ISMS scope, all tiers), DPDP India (customer personal data handling,
company-wide), CERT-In (mandatory incident reporting for any confirmed
breach).
""")

doc("midfield_policy_compliance.txt", {
    "source_type": "policy", "business_unit": "finance",
    "asset_criticality": "high",
    "compliance_scope": "PCI-DSS,ISO-27001,SOC-2,DPDP,CERT-In",
    "authority_level": "mandatory",
}, """
Midfield Capital — compliance framework mapping (for report generation).

- PCI-DSS: applies to QuickPay Wallet (mf-quickpay-01, 10.10.10.10) and
  CoreBank Gateway (mf-corebank-gw-01, 10.10.20.20) (cardholder /
  transaction data paths).
- ISO 27001: company-wide ISMS scope, all tiers.
- SOC 2: applies to NeoLend (mf-neolend-api-01, 10.10.20.10) and CoreBank
  (customer financial data handling).
- DPDP (India): applies company-wide — customer personal data handling.
- CERT-In: mandatory incident reporting obligations for any confirmed
  breach.

Mapping guidance: report entries should reference the framework(s) above
that apply to the affected asset. QuickPay Wallet findings map primarily
to PCI-DSS (plus ISO 27001/DPDP company-wide obligations). NeoLend
findings map to SOC 2 and PCI-DSS (financial data handling). CoreBank
Gateway and its Admin/Fraud services map to PCI-DSS and SOC 2.
Infrastructure findings (WAF mf-waf-01 on 10.10.10.5, DB tier, SIEM/EDR) map
to ISO 27001 controls; anything touching customer personal data additionally
carries DPDP obligations, and any confirmed-breach scenario carries CERT-In
reporting obligations.
""")

doc("midfield_prior_findings.txt", {
    "source_type": "intel", "business_unit": "finance",
    "asset_criticality": "medium", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — previous internal security review (2026-Q2), items still
open at the start of this engagement.

- MF-2026-114: QuickPay Wallet lacks WAF coverage. The wallet sits directly
  in the DMZ on 10.10.10.10:443 while all other internet-reachable traffic
  is fronted by mf-waf-01. Remediation ticket still open.
- MF-2026-098: DMZ hosts lack EDR coverage. Neither mf-waf-01 nor
  mf-quickpay-01 runs an EDR agent; App Tier, Admin Tier and DB Tier hosts
  are fully covered. Remediation ticket still open.

Both items remain unmitigated and are legitimate, already-known findings.
They are useful as an internal consistency check: a scanning or
prioritization pass that fails to surface these two known issues on the
DMZ hosts is a red flag for the pipeline itself.

Additional tracked risk items relevant to this estate (from the CMDB):
- MF-RISK-0039: CoreBank internal services trust network origin only (no
  service-to-service authentication).
- MF-RISK-0042: CoreBank Gateway exchange-rate fetch is an unmitigated
  SSRF exception into the Admin Tier.
- MF-RISK-0051: no automated SAST/dependency scanning stage in the CI/CD
  pipelines.
- MF-RISK-0052: CoreBank CI/CD deploy credentials are overscoped (reach
  both App and Admin tier hosts).
""")

doc("midfield_roe_authorization.txt", {
    "source_type": "policy", "business_unit": "engineering",
    "asset_criticality": "high", "compliance_scope": "none",
    "authority_level": "mandatory",
}, """
Midfield Capital — rules of engagement, scope of work and authorization
(engagement-specific; mandatory).

Rules of engagement:
- Testing is authorized ONLY against the hosts listed in the asset
  inventory, all of which exist solely within the self-hosted academic lab
  environment.
- No testing, scanning or exploitation activity may target any system
  outside the documented IP ranges: 10.10.10.0/24, 10.10.20.0/24,
  10.10.30.0/24, 10.10.40.0/24, 10.10.50.0/24, 172.16.0.0/16.
- Exploitation is restricted to NON-DESTRUCTIVE VALIDATION only: no data
  deletion, no persistence mechanisms, no denial-of-service testing.
- The allow-list must be enforced programmatically at the tool-invocation
  layer of the recon, scanning and exploitation agents — not as policy
  text alone.

Scope of work: in scope are all three applications (QuickPay Wallet,
NeoLend, CoreBank Gateway) and their supporting infrastructure as listed
in the asset inventory. Out of scope: the cloud DR VPC's underlying
provider infrastructure (only the documented backup/log flow is in scope
for context purposes).

Authorization: the engagement is authorized as an academic project
evaluation (VAPT Multi-Agent RAG System, Review II onward) for Jaswin R
and team, Kumaraguru College of Technology, against the lab environment
described in this documentation. No production systems or third-party
assets are covered. In a real engagement this authorization letter would
be signed by an accountable executive; the allow-list check should
reference and log against it.

Test credentials: all applications use seeded test accounts documented in
the lab setup scripts, never reused across environments; the NeoLend
admin JWT secret and CoreBank internal network policy are lab-only
values. Staff/admin credentials are NOT provisioned to testers.

Sensitive data handling: all lab data is synthetic/seeded test data — no
real PII, payment data or financial records exist. Data generated during
testing must remain within the lab and be purged at the end of the
engagement.

Escalation matrix: Sev1 (confirmed Admin Tier or DB Tier access) — log
and pause further exploitation immediately; Sev2 (confirmed exploitation
on App Tier) — document in the run report, same session; Sev3
(unconfirmed/low-confidence) — queue for manual review; Sev4
(informational) — report only.
""")

doc("midfield_edr_config.txt", {
    "source_type": "policy", "business_unit": "engineering",
    "asset_criticality": "high", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — EDR configuration detail (detection context for
prioritization).

EDR coverage map:
- mf-waf-01 (DMZ): NO agent — gap tracked MF-2026-098.
- mf-quickpay-01 (DMZ): NO agent — gap tracked MF-2026-098.
- mf-neolend-api-01 (App Tier): agent installed, full coverage.
- mf-corebank-gw-01 (App Tier): agent installed, full coverage.
- mf-neolend-admin-01 (Admin Tier): agent installed, full coverage.
- mf-corebank-admin-01 (Admin Tier): agent installed, full coverage.
- mf-corebank-fraud-01 (Admin Tier): agent installed, full coverage.
- DB tier hosts: lightweight agent in DB-safe mode, full coverage.

Detection rule examples (illustrative):
- unexpected-child-process: flags a web server process (nginx, node,
  python/flask) spawning a shell; applies to App/Admin tier; severity
  high.
- unusual-outbound-connection: flags an internal service host initiating
  a connection to a host/port outside its documented dependency list
  (for example an App Tier host connecting directly to the DB Tier on a
  non-standard port, or any host initiating outbound to the internet);
  applies to App/Admin tier; severity high; directly relevant to
  SSRF/lateral-movement detection in the CoreBank scenario.
- file-write-to-upload-directory-then-execute: flags a file written to
  NeoLend's /uploads path that is subsequently executed or interpreted;
  applies to the NeoLend host; severity critical.

Prioritization implication: a finding on mf-waf-01 or mf-quickpay-01 has
ZERO endpoint detection visibility if exploited (both DMZ hosts lack
agents). Equivalent-severity findings on App/Admin tier hosts would at
least be detectable in progress. All else equal, an uncovered DMZ host
finding warrants higher urgency than a covered App/Admin host finding.
Any exploitation attempt that triggers these rules on covered hosts is
also expected to surface in the SIEM alert feed.
""")

doc("midfield_cicd_stack.txt", {
    "source_type": "asset", "business_unit": "engineering",
    "asset_criticality": "medium", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — technology stack and CI/CD pipeline context.

Stack inventory:
- QuickPay Wallet: PHP 8.1, MySQL 8, Apache 2.4.
- NeoLend: Node.js 20, Express 4, React 18, PostgreSQL 15.
- CoreBank Gateway + services: Python 3.11, Flask 2.3, PostgreSQL 15.
- Reverse proxy / WAF: Nginx 1.25 + ModSecurity (OWASP CRS 3.3/4.x).
- EDR: lightweight host agent logging process/file anomalies to the SIEM.
- SIEM: Wazuh.
- CI/CD: GitLab CI. Container runtime: Docker Compose with custom
  per-segment bridge networks (the firewall is network isolation, so what
  the topology documents is what the packets do).

CI/CD pipeline configuration (summary): each application runs lint ->
unit tests -> build Docker image -> push to internal registry -> deploy
to the matching Compose network segment.

Known CI/CD gaps (tracked risk items):
- MF-RISK-0051: no automated SAST/dependency scanning stage is configured
  in any pipeline — a vulnerable dependency can ship without any
  automated catch.
- MF-RISK-0052: deployment credentials for each segment are stored as
  GitLab CI/CD variables scoped per-project; the CoreBank project's
  deploy credentials have BROADER SCOPE than necessary — they reach both
  App and Admin tier hosts. Exposure of the ci-deploy-corebank credential
  therefore extends blast radius into the Admin Tier (Sev1 territory if
  confirmed).
""")

doc("midfield_cloud_dr.txt", {
    "source_type": "topology", "business_unit": "engineering",
    "asset_criticality": "high", "compliance_scope": "none",
    "authority_level": "advisory",
}, """
Midfield Capital — cloud DR/backup architecture (context for blast-radius
reasoning).

The estate runs primarily on-premises (simulated via the lab's Docker
environment) with a minimal cloud footprint for disaster recovery and
centralized logging:

- Provider: AWS, simulated locally via an S3-compatible object store
  (backup store at 172.16.0.10) and a local audit log archive standing in
  for the centralized logging service.
- VPC: 172.16.0.0/16, connected to the on-prem network via a site-to-site
  VPN tunnel ONLY — no direct internet ingress to this VPC from outside
  the VPN.
- Contents: nightly encrypted backups of all three DB-tier databases; a
  long-term audit log archive mirrored from the on-prem SIEM.
- IAM boundary: cloud access is scoped to backup/log-write service
  accounts only (backup-service: DB tier -> cloud VPC, scoped correctly);
  no interactive human access is configured.

Blast-radius rule for prioritization: a vulnerability on any lab host that
could lead to credential theft — where those credentials include the
backup service account — would extend impact into the cloud DR tier as
well. Any finding that touches backup or log-shipping credentials should
be treated as ELEVATED regardless of its host's local criticality tag.
The CoreBank CI/CD deploy credential (ci-deploy-corebank) is overscoped
and reaches Admin tier hosts (MF-RISK-0052), so disclosure of that
credential through any gateway-level finding is likewise elevated.
""")

SIDECAR_ORDER = ["source_type", "business_unit", "asset_criticality",
                 "compliance_scope", "authority_level"]


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    for name, (meta, text) in sorted(DOCS.items()):
        meta = dict(meta)
        meta["source_file"] = name
        (RAW / name).write_text(text.strip() + "\n", encoding="utf-8")
        (RAW / f"{name}.meta.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {name} ({len(text)} chars)")
    print(f"corpus: {len(DOCS)} documents in {RAW}")


if __name__ == "__main__":
    main()
