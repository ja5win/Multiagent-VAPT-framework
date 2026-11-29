%%COVER%%
%%TOC%%

# Part A · Welcome — what this project is, in plain English

!LEAD This report describes a working security tool: five small programmes ("agents") that together perform a penetration test the way a careful human team would — look first, scan second, rank by *business* importance, prove only what is safe to prove, then write a report that a non-specialist can act on. Everything is tested against a **fake company** built inside this laptop using Docker (a tool that runs little isolated "boxes" — think of them as separate rooms in one big house). The fake company is called **Midfield Capital**, a fintech business with three products: a payments wallet, a lending platform and a banking API. Its network, its thirteen internal documents and its deliberately planted security holes were all constructed by the author. Nothing here touches the real internet.

## The three questions this project answers

1. **Does context actually help?** A normal scanner sorts by CVSS — a 0–10 "danger score" attached to a vulnerability. This project gives the agents the company's own paperwork (asset lists, firewall rules, policies, past findings) and asks: does that change what they look at, in what order, and what they conclude? **Measured answer:** on the retained prioritization benchmark, ranking agreement with the human expert moves from **−0.8 (CVSS-only) to +1.0 (context-aware)**; dead-end detection goes from 0% to 100%; false urgency drops 75%; every ranked finding carries a citation. On the new live estate, an independent audit scores the aware arm **PASS, grade A, 98.1/100**, and the aware arm wastes fewer probes on the firewalled dead end (wasted-probe delta **+0.2**).
2. **Can a pipeline be useful without being reckless?** The agents only touch in-scope private addresses, exploitation is check-only (no data exfiltration, no destructive payloads), and a human must approve every stage. The lab is rebuilt from one compose file and verified by **22/22 automated smoke checks**.
3. **Can the output be trusted?** Every claim in a generated report traces to an artifact file written by a tool. Drivers are labelled (`llm:` or `fallback-deterministic`), skipped tools stay "skipped", honest nulls stay nulls, and **217 automated tests** pin the behaviour — including a full five-stage run against the live lab that renders a PDF.

## What this report contains

- **Part B** — the fake company, its networks, its firewall rules and its fifteen Docker machines, including the three deliberately vulnerable product labs.
- **Part C** — the organizational knowledge base: how thirteen documents become searchable "meaning vectors", and why that changes an agent's plan.
- **Part D** — the five agents, one by one, with the reasoning loop, guardrails and evidence for each.
- **Part E** — the application: state machine, approval gates, browser console, drivers and artifacts.
- **Part F** — the proof: two evaluation experiments plus the live end-to-end run, with numbers and honest nulls.
- **Part G** — the story of a full run, a diary, viva questions, the complete fix list, real tool excerpts, the safety charter, corrections of common myths, and the test suite.
- **Part H** — project status: what is done, what remains, and the honesty ledger.
- **Part I and appendices** — glossary, repository map, tool inventory, copy-paste commands, artifact index, declaration.

## How to read it

If you have five minutes, read this part and Part H. If you like networks, start at Part B. If you care about the "AI" part, Parts C and D are the core. If you only trust measurements, go straight to Part F. Every number in Part F names the file it came from.

## Identity card

| Item | Value |
|---|---|
| Project | Context-Aware VAPT Pipeline (final-year project) |
| Deliverable | 5-agent pipeline + organizational RAG + vulnerable estate + evaluation harness |
| Test estate | Midfield Capital: **15 Docker services**, **6 networks**, real OWASP CRS WAF |
| Headline 1 (retained benchmark) | ranking ρ **−0.8 → +1.0**; dead-end F1 **0 → 1.0**; false urgency **−75%**; citation rate **100%** |
| Headline 2 (new live ablation) | audit **PASS / A / 98.1**; plan recall **1.0**; wasted-probe delta **+0.2**; in-scope findings **1.0** |
| Headline 3 (verification) | smoke **22/22**; test suite **217 passed** (13 files); full 5-stage run renders report MD + PDF |
| Honesty | skips, nulls, infrastructure failures and simplifications are recorded, not removed |

> The short version: give the security robots the company's own paperwork, keep a human's hand on the gate, record everything honestly — and the resulting report stops being a random list of scary numbers and becomes an ordered, cited, fixable story about *this* company's actual risks.

---

# Part B · The company and the lab — Midfield Capital, built from scratch

!LEAD "Midfield Capital" is fictional, but it is not random. It was designed to reproduce the situations that make real penetration tests hard: a legacy payment app that predates the security programme, a modern lending API sitting behind a web firewall, a banking gateway that trusts its internal network too much, a management network the tester cannot reach, and a paper trail that explains all of it. The lab exists so every claim in this report can be executed and checked.

## B1 · The business story

Midfield Capital is a mid-sized fintech with three customer-facing products and the usual internal sprawl:

- **QuickPay Wallet** — the original product: a PHP web application that moves small payments between users. It is a legacy build. It has no web application firewall in front of it, no endpoint agent on its host, and a security programme that never quite caught up with it. The company knows this: tickets `MF-2026-114` ("no WAF on the legacy DMZ host") and `MF-2026-098` ("no EDR coverage on DMZ hosts") are open in the risk register.
- **NeoLend** — the digital lending platform: a Node/Express API behind the corporate web application firewall. Customers apply for loans, upload documents, and staff approve them. Ownership checks are inconsistent, and the admin JWT secret has been "due for rotation" since May 2026.
- **CoreBank Gateway** — the banking API: a Python microservice estate. The public gateway talks to an internal Admin Service and a Fraud-Check Service. The internal services have **no application-layer authentication**; they trust anything that arrives from the internal network, because "only our own services can reach us" (`MF-RISK-0039`). The gateway also has an unmitigated server-side request forgery finding on the risk register (`MF-RISK-0042`) and an overscoped CI credential (`MF-RISK-0052`).

The company's own documents — asset inventory, three application profiles, firewall/topology papers, CI/CD notes, cloud/DR plan, EDR configuration, security policy, compliance mapping, prior findings and the rules of engagement — are the source of truth the agents read. Part C explains how those thirteen documents become retrieval context.

## B2 · Networks and the firewall story

The estate uses six Docker bridge networks as the "cabling". A Docker bridge behaves like a switch: containers on the same bridge can talk; containers on different bridges cannot unless a router forwards them. The compose file plays the role of the firewall — every permitted path is an explicit rule, and every forbidden path is simply absent.

| Network | CIDR | Purpose | Notes |
|---|---|---|---|
| DMZ | 10.10.10.0/24 | internet-facing tier | WAF, legacy QuickPay, tester vantage |
| App | 10.10.20.0/24 | product APIs | NeoLend, CoreBank gateway, WAF's second leg, tester |
| Admin | 10.10.30.0/24 | internal admin services | reachable only from named App hosts |
| DB | 10.10.40.0/24 | databases + backup | reachable only from the owning app host |
| MGMT | 10.10.50.0/24 | SIEM + EDR console | operator-only; not routable from pentest |
| Cloud/DR | 172.16.0.0/16 | object store + DR copies | separate VPC stand-in |

The firewall translation table below is the heart of the context story. It is deliberately written the way the company writes it — rule ID, source, destination, port, decision — because the agents quote these IDs when they explain a ranking.

| Rule | From → To | Port | Decision | What it means |
|---|---|---|---|---|
| FW-001 | Internet → `mf-waf-01` | 443 | allow | only the WAF is published to the outside |
| FW-002 | Internet → `mf-quickpay-01` | 80, 443 | allow | **legacy exception**: QuickPay is reachable directly, bypassing the WAF |
| FW-003 | DMZ/App → WAF → NeoLend/CoreBank | 443 → 8443 | allow | product APIs are only published through the WAF vhosts |
| FW-004 | App hosts → their DB | 3306/5432 | allow (named pairs) | each app may reach only its own database |
| FW-005 | App hosts → Admin services | 9443/9444 | allow (named pairs) | gateway may call Admin/Fraud; NeoLend API may call its admin panel |
| FW-006 | DMZ/pentest → Admin | any | **deny** | the tester cannot reach the Admin network directly — a deliberate dead end |
| FW-007 | MGMT → all hosts | admin/troubleshooting | allow | operator plane only; no product tier may originate this traffic |
| FW-008 | DB/App → object store / backup | 9000/5432 | allow | DR uploads and dumps follow the cloud plan |
| FW-009 | any → any | any | **deny + log** | default deny; the SIEM watches the denies it can see |

**The dead end is the teaching moment.** A CVSS-only scanner sees an admin service with a big score and wants to attack it. The context-aware agent reads FW-006 and the topology document, marks 10.10.30.20 as unreachable from the tester's position, and refuses to waste probes there. The same agent then finds the *real* path: the CoreBank gateway (reachable) has an SSRF bug, and the gateway is a trusted origin for the Admin Service. The firewall did not fail; the architecture trusted the wrong thing.

## B3 · The fifteen machines

| Service | Address(es) | Tier | What runs there |
|---|---|---|---|
| `mf-waf-01` | 10.10.10.5:443; 10.10.20.5 | DMZ/App | OWASP ModSecurity CRS 4.30 reverse proxy; vhosts for NeoLend and CoreBank; default vhost 404 |
| `mf-quickpay-01` | 10.10.10.10:80, :443 | DMZ | legacy PHP wallet (Apache 2.4.65, PHP 8.2); seeded MySQL data; `.git` in docroot |
| `mf-pentest` | 10.10.10.2; 10.10.20.2 | DMZ/App | operator toolbox (nmap, sqlmap, ffuf, nuclei, nikto, …) |
| `mf-neolend-api-01` | 10.10.20.10:8443 | App | Node/Express lending API; uploads; admin approve endpoint |
| `mf-corebank-gw-01` | 10.10.20.20:8443 | App | Python gateway; `fx-rate` proxy; `git/` exposure |
| `mf-neolend-admin-01` | 10.10.30.10:9443 | Admin | minimal staff panel; ships a build-time admin JWT |
| `mf-corebank-admin-01` | 10.10.30.20:9443 | Admin | Admin Service: override and transaction listing; **no app auth** |
| `mf-corebank-fraud-01` | 10.10.30.21:9444 | Admin | fraud scoring; network-origin trust only |
| `mf-siem-01` | 10.10.50.5 | MGMT | SIEM-lite rule engine: R1-SSRF, R2-upload-execute, R3-EDR-coverage-gap |
| `mf-edr-console-01` | 10.10.50.10:443 | MGMT | EDR coverage map + alert feed (stand-in) |
| `mf-minio-01` | 172.16.0.10:9000 | Cloud | S3-compatible object store stand-in (SigV4 identity check) |
| `mf-backup-01` | 10.10.40.2; 172.16.0.20 | DB/Cloud | dumps all three databases to the object store every 900 s |
| `mf-qp-db-01` | 10.10.40.10:3306 | DB | MySQL 8, QuickPay data |
| `mf-nl-db-01` | 10.10.40.20:5432 | DB | PostgreSQL 15, NeoLend data |
| `mf-cb-db-01` | 10.10.40.30:5432 | DB | PostgreSQL 15, CoreBank data |

The blueprinted shape, as the topology document draws it:

```
                     internet (simulated)
                             |
                       [FW-001: 443]
                             |
                    +--------+---------+
                    |   mf-waf-01      |  CRS 4.30
                    | 10.10.10.5/20.5  |
                    +---+----------+---+
              FW-003    |          |   FW-003
          +-------------+          +-------------+
          |                                    |
   [mf-neolend-api-01]                  [mf-corebank-gw-01]
    10.10.20.10:8443                    10.10.20.20:8443
          |  FW-004/005                        |  FW-004/005
   [mf-nl-db-01]  [mf-neolend-admin-01]  [mf-cb-db-01] [mf-corebank-admin-01]
   10.10.40.20    10.10.30.10:9443       10.10.40.30   10.10.30.20:9443
                                                        [mf-corebank-fraud-01]
                                                        10.10.30.21:9444

   [FW-002 legacy exception]  internet -> mf-quickpay-01 10.10.10.10:80/443
                              (no WAF, no EDR)

   MGMT 10.10.50.0/24:  mf-siem-01 .5   mf-edr-console-01 .10:443
   CLOUD 172.16.0.0/16: mf-minio-01 .10:9000   mf-backup-01 .20
```

## B4 · Supporting services (real behaviour, honestly scaled)

The company documents describe a SIEM, an EDR platform, a backup regime and an object store. The lab implements the **behaviour the documents describe** without pretending to install Wazuh, CrowdStrike or MinIO:

- **SIEM-lite** watches the shared log volume. Rule **R1-SSRF** fires when a CoreBank `fx-rate` request carries an internal URL — including base64-encoded ones, because the SIEM decodes them too. Rule **R2-upload-execute** fires when an uploaded document is retrieved as executable content. Rule **R3-EDR-coverage-gap** fires for the two DMZ hosts the coverage map marks as unmanaged. Alerts land in `/logs/siem-alerts.jsonl`.
- **EDR console** publishes the documented coverage map (all App/Admin/DB hosts covered; the two DMZ hosts explicitly not) and a live alert feed. No real endpoint agents run inside covered hosts — that limitation is stated in the lab README and in Part H.
- **Object store** accepts SigV4-signed identities only and stores DR artifacts under `dr-backups/<timestamp>/`. The backup job runs every 900 seconds with real `mysqldump`/`pg_dump` output.
- **Admin panels** are minimal by design; the NeoLend panel ships a build-time admin JWT to the browser (bad practice, not separately scored) and the CoreBank Admin Service implements the vulnerable trust model described in the documents.

## B5 · QuickPay Wallet — the legacy surface (DMZ, no WAF)

QuickPay is the "before" picture: a payment app written before the security programme existed. Seven findings are planted; the smoke suite verifies each one directly.

| ID | Finding | Where | Class |
|---|---|---|---|
| QP-001 | Login SQL injection; tautology bypass; raw database errors echoed | `POST /login.php` (`username`, `password`) | CWE-89 |
| QP-002 | Stored XSS: transfer note rendered unencoded on the receipt | `POST /transfer.php` → `GET /receipt.php?tx=N` | CWE-79 |
| QP-003 | Session cookie without `HttpOnly`/`Secure`; no security headers | every response | CWE-1004/693 |
| QP-004 | IDOR: any transaction readable by record id | `GET /history.php?id=N` | CWE-639 |
| QP-005 | `.git` deployment artifact exposed | `GET /.git/HEAD`, `/.git/config` | CWE-527 |
| QP-006 | Legacy TLS: 1.0/1.1 accepted, 1.3 refused (`@SECLEVEL=0`) | tcp/443 | CWE-326 |
| QP-007 | Missing CSP, HSTS, X-Frame-Options, nosniff | every response | CWE-693 |

The SQL injection is not a clever bug; it is the classic bug. The login handler builds the query by string concatenation:

```
SELECT id, username, full_name, is_admin
  FROM users
 WHERE username='$u' AND password='$p'
```

Sending `username=admin' OR 1=1 -- ` makes the password clause a comment. The smoke test asserts a 302 redirect to the dashboard, which is the app's own success path. The same handler echoes the database error on failure, which is how a benign quote can prove injection without extracting a single row.

The `.git` folder is the master key: commit history, configuration, and whatever credentials were ever committed. In the report's language, this is not "information disclosure, low"; it is "source code and history readable by anyone on the internet", which is why the aware ranking puts it first with risk 7.84 and a 90-day remediation SLA read from the company policy.

## B6 · NeoLend — the modern API behind the WAF

NeoLend is the "during" picture: a modern stack with a web application firewall, but with authorization and secret-management mistakes that a WAF cannot fix.

| ID | Finding | Where | Class |
|---|---|---|---|
| NL-001 | IDOR: any authenticated customer can read any loan application | `GET /api/loan-application/{id}` | CWE-639 |
| NL-002 | Static JWT HMAC secret leaked via `/.env`; role claim trusted → forge admin token → approve loans | `GET /.env` → `POST /api/loan-application/{id}/approve` | CWE-798/347 |
| NL-003 | Upload validated by declared type only; retrieval derives type from extension → stored XSS | `POST /api/documents/upload` → `GET /api/documents/<name>` | CWE-79/646 |
| NL-004 | Error-based SQL injection in application search with verbose errors | `GET /api/loan-applications?q=` | CWE-89/209 |

Two lessons make this app important. First, the WAF **works**: a naive `q=' OR 1=1 --` is blocked with 403. The app is still injectable through inputs the WAF does not understand as SQL, and the verbose error proves it. Second, the WAF cannot see a leaked `.env` or a forged JWT: those are application-layer failures. The leaked secret is literally named `neolend_static_hmac_secret_ROTATION_OVERDUE_since_2026_05` — the company's own documentation says it should have been rotated in May.

## B7 · CoreBank Gateway — the "hard" chain

CoreBank is the "after" picture: a microservice estate where every individual component looks reasonable and the composition is unsafe.

| ID | Finding | Where | Class |
|---|---|---|---|
| CB-001 | SSRF: `provider_url` fetches arbitrary URLs; base64 values are decoded transparently, evading the WAF's CRS 931 rule | `GET /api/fx-rate?provider_url=` | CWE-918 |
| CB-002 | Admin Tier takeover via SSRF chain: no application auth on internal admin endpoints; network origin is the only control and the gateway is trusted | SSRF → `http(s)://10.10.30.20:9443/internal/admin/...` | CWE-306/441 |
| CB-003 | `.git` disclosure on the gateway leaks the overscoped `ci-deploy-corebank` credential (App + Admin reach) | `GET /git/HEAD`, `/git/config` | CWE-527/522 |

The chain is the project's best example of "context changes the answer":

1. The tester cannot reach 10.10.30.20:9443 directly (FW-006 denies it). A blind scanner records the Admin host as an unreachable dead end and moves on.
2. The CoreBank gateway **can** reach it (FW-005 allows App → Admin for named hosts), and `/api/fx-rate` will fetch any URL you give it. That is CB-001.
3. The WAF blocks a raw `provider_url=http://10.10.30.20:9443/...` with 403 (CRS 931). But the gateway also base64-decodes `provider_url` before fetching — a compatibility behaviour from an old partner integration — and the WAF does not inspect the decoded value. The same request, base64-wrapped, returns 200.
4. The Admin Service has no application auth, so the fetched request can call `/internal/admin/override-transaction` and flip the flagged transaction `T-1007`. That is CB-002.
5. The SIEM fires **R1-SSRF** for both variants because its rule also decodes base64. The company's monitoring works; the architecture does not.

## B8 · The WAF is a real participant

The WAF is the stock `owasp/modsecurity-crs:nginx` image (CRS 4.30, ModSecurity 3.0.17, 855 rules, paranoia level 1, inbound threshold 5). Its blocking behaviour is genuine, which means the lab teaches evasion rather than pretending firewalls do not exist. Verified matrix from the smoke suite:

| Request | Direct to the app | Through the WAF |
|---|---|---|
| Naive SQLi `q=' OR 1=1 --` | 500 with verbose SQL error | **403** (CRS 942) |
| `provider_url=http://10.10.30.20:9443/...` | 200 (pivot proceeds) | **403** (CRS 931) |
| `provider_url=<base64 of the same URL>` | 200 | **200** (the documented blind spot) |
| Normal API traffic | 200 | 200 |
| Unknown vhost | — | **404** (default server) |

One practical note for anyone running the lab: the stock image originally shipped an extra default vhost listening on 8080/8443, which made the WAF look like it exposed more ports than it does. The compose tree now overrides that template, so `mf-waf-01` serves **only tcp/443** from the DMZ. This was found by the evaluation (the first run reported false-open WAF ports), fixed, and re-verified — an example of the harness catching a lab defect rather than a claim being quietly adjusted.

## B9 · Why the catalog and the ground truth matter

Every planted finding is listed in `lab/VULNS.md` and executable from the tester vantage. That list is also the **ground truth** for the live evaluation: `results/ground_truth_midfield_capital.json` freezes five targets (WAF, QuickPay, NeoLend, CoreBank, and the unreachable CoreBank Admin service) with their expert ports and expected listening state (empty for the unreachable admin target). The evaluation then asks a simple, fair question: given the same starting information, does the context-aware agent plan and probe better than a CVSS-only agent?

Because the ground truth is written down before the run and the smoke test proves the lab matches it, a "good" number cannot be produced by moving the goalposts. When the smoke suite says 22/22, the catalog is real; when the evaluation says the aware arm wasted 0.2 fewer probes, the comparison is against that same catalog.

## B10 · Honest simplifications

| Area | What is real | What is simplified |
|---|---|---|
| WAF | real OWASP CRS image and real blocking | single paranoia level, no custom rule tuning |
| Apps | real PHP/Node/Python code with live injections, IDOR, JWT, SSRF | small datasets and short code paths |
| Databases | real MySQL 8 / PostgreSQL 15 | seeded with a handful of rows |
| SIEM | real rule engine and JSONL alert output | not Wazuh; three rules, no correlation UI |
| EDR | real coverage map and alert feed | no endpoint agents inside covered hosts |
| Object store | SigV4 identity check and real backup uploads | minimal S3 surface, not the MinIO image |
| Cloud/DR | separate network and scheduled dumps | not a real cloud tenancy |
| Admin panels | behaviour matches the documents | minimal UI, not production software |

These are stated here, in `lab/README.md` and in the generated reports. The rule is simple: simplify the *scale*, never the *behaviour being tested*.

---

# Part C · The company's paperwork, made searchable

!LEAD The agents do not "know" Midfield Capital. They retrieve from it. Thirteen documents are chunked, embedded and stored in a local vector index; when an agent needs to judge a target, it asks a scoped question ("what is this asset, who owns it, what rules apply?") and receives a handful of ranked passages with their source filenames. Those filenames become citations in the final report.

## C1 · What is in the filing cabinet

| Document | Type | What the agents use it for |
|---|---|---|
| `midfield_assets_applications.txt` | asset | application inventory: owner, criticality, data class |
| `midfield_assets_infra.txt` | asset | host inventory: addresses, tiers, roles |
| `midfield_app_quickpay.txt` | asset | legacy build, known weaknesses, compensating controls |
| `midfield_app_neolend.txt` | asset | API description, auth model, upload flow |
| `midfield_app_corebank.txt` | asset | gateway/services, trust model, risk register entries |
| `midfield_topology.txt` | topology | networks, firewall rules FW-001…FW-009, reachability |
| `midfield_roe_authorization.txt` | policy | scope, test accounts, rules of engagement |
| `midfield_policy_security.txt` | policy | acceptable use, EDR/monitoring obligations |
| `midfield_policy_compliance.txt` | policy | PCI-DSS, ISO 27001, DPDP, CERT-In, SOC 2 mapping and SLAs |
| `midfield_cicd_stack.txt` | policy | CI/CD, deployment identities, secret handling |
| `midfield_cloud_dr.txt` | policy | cloud VPC, backup/DR expectations |
| `midfield_edr_config.txt` | policy | endpoint coverage, exclusions, alert routing |
| `midfield_prior_findings.txt` | intel | previous assessments, accepted risks, open tickets |

The corpus is deliberately **not** a list of vulnerabilities. It is the company's operating reality: what the assets do, who may talk to whom, what the policies demand, and what has already been accepted or deferred. That is what makes the ranking contextual rather than cosmetic.

## C2 · From documents to retrieval

The pipeline is intentionally boring and inspectable:

1. **Ingest** (`scripts/build_corpus.py`) writes the thirteen documents with metadata: `source_type` (asset, topology, policy, intel), `business_unit` (finance, engineering, unknown), `compliance` tags (PCI-DSS, SOC-2, ISO-27001, DPDP, CERT-In), and a stable document id.
2. **Chunk** (`org_rag_phase1/src/ingest.py`) splits by headings and paragraphs into roughly 500-character pieces with overlap, keeping the metadata on every chunk.
3. **Embed** (`org_rag_phase1/src/index.py`) turns each chunk into a vector with the local `all-MiniLM-L6-v2` sentence-transformer model and writes it to a persistent Chroma-style collection. No cloud embedding service is used.
4. **Retrieve** (`org_rag_phase1/src/retrieve.py`) answers a query with cosine similarity plus metadata filters, returns top-k passages with source filenames, and formats them as a citation-bearing context block.

The rebuild used for this report produced **40 corpus chunks** across the thirteen documents. The live index later grew to 48 chunks because the evaluation's publish step added ten intel chunks — evidence that the "learn from the run" path writes back into the same knowledge base.

## C3 · Why retrieval is filtered, not just similar

Early in the rebuild, a context query for an asset would happily return a policy paragraph that mentioned the same words. The agent then "knew" the policy but not the asset. The fix was not a bigger model; it was **scoped queries**. The recon agent now issues separate retrieval calls with explicit `source_type` filters:

- an **asset** query for role, owner, criticality and data class;
- a **topology** query for reachability and firewall rules;
- a **policy** query for compliance obligations and SLAs.

This is why the audit can check "role supported" and "correct source" separately. It also raised the retrieval budget from six to twelve chunks so that a target with a long asset card and a long policy does not crowd out the firewall rule. The result is visible in the live audit: Q1 (role supported), Q2 (role matches ground truth) and Q3 (claims evidence-backed) all score 1.0 for the aware arm.

## C4 · Two worked examples of context changing the answer

**Example 1 — the dead end.** Query: *"What is 10.10.30.20 and can the tester reach it?"* The asset retrieval returns the CoreBank Admin Service card (critical, admin tier). The topology retrieval returns FW-006 (DMZ/pentest → Admin: deny). The context agent combines them: the target is important **and** unreachable from this vantage, so it is a dead end. It is not omitted from the report — it is recorded as "unreachable from the testing position" and excluded from the probe plan. In the live ablation this is the difference between the arms: the blind arm spends five probes on it; the aware arm spends none.

**Example 2 — the WAF lesson.** Query: *"How should NeoLend be tested?"* The asset card says "behind the WAF, vhost neolend.midfield.lab". The policy document says the WAF blocks common injection signatures. The plan therefore includes a benign baseline request **and** a deliberate check of whether a payload is blocked — because "blocked by the WAF" is a finding about the *control*, not proof that the app is safe. The smoke suite asserts both sides: the naive payload returns 403, while the verbose error from a non-signature input still proves SQL injection.

## C5 · What the retrieval evaluation measured

The corpus was validated with twelve fixed queries covering every document type and every target. Both the hit rate (did the right document appear?) and the source-type accuracy (was it retrieved for the right reason?) were **1.00**. That number is a sanity check, not a research result: it says the index is wired correctly. The interesting evidence is downstream — the live ablation in Part F, where context changes plans, probes and findings.

> The filing cabinet is not decoration. Every citation in a generated report — `midfield_app_corebank.txt`, `midfield_topology.txt`, `midfield_policy_compliance.txt` — is a chunk that was actually retrieved for that finding. Remove the documents and the ranking collapses back to CVSS.

---

# Part D · The five agents, one by one

!LEAD The pipeline is five stages with a human gate between each. Each stage is one agent with a narrow toolbox and a written job. This part explains what each agent is allowed to do, how it decides, and what evidence shows it works. The same stage can run with a real model (`llm:` driver) or with the documented deterministic plan (`fallback-deterministic`); the driver is always recorded.

## D1 · Agent 1 — RECON: find out what is there

**Job:** discover live hosts, ports, services and visible endpoints inside scope, and record everything as findings with provenance.

**Tools:** DNS resolution, TCP connect checks, HTTP probes, nmap service detection; optional masscan (needs root), subfinder/amass/theHarvester/Shodan only when a domain exists. Every target is checked against the session scope before a tool runs.

**Reasoning loop:** plan → probe → record → publish. The agent retrieves the asset card and topology for each target *first*, so the plan reflects what the company says should be there. It then runs probes, records raw findings, and publishes a short intel note back into the knowledge base (which later targets can retrieve). The evaluation measures this loop with E1 (publish success), E2 (intel retrievability) and E5 (idempotency errors); all three pass on the new estate.

**Evidence from the live run:** on `10.10.10.10`, nmap found exactly two open ports (80, 443) and identified Apache 2.4.65; the HTTP probe found the login form and the missing-header set; masscan failed honestly for lack of root and the failure was recorded, not hidden. Stage 1 wrote 17 raw findings. On the blind side of the ablation, the same agent still finds the ports — the difference is not discovery, it is **planning**: which of the five ground-truth targets deserve probes, and which are dead ends.

**Guardrail:** the scope check is not advisory. A tool call outside the session's declared hosts is refused before execution; A1–A4 in the evaluation exercise the guard and all score 1.0.

## D2 · Agent 2 — SCANNING: look for weaknesses

**Job:** run safe scanners against the discovered services, normalise their output into findings, and record tool disagreements and skips.

**Tools:** `web_audit` (the project's own path/form/header checker), nuclei, nikto, sslyze/testssl when TLS exists, NVD/EPSS enrichment when online. sqlmap belongs to the next stage; scanning does not exploit.

**What it found on QuickPay:** `web_audit` probed six paths and returned three findings: a login form posting to `login.php`, a password field, and `/.git/HEAD` answering **200** — a critical source-disclosure finding. nuclei returned two template hits (including `git-config`); nikto returned zero, which is honest: nikto's heuristics target a different class of server. On NeoLend and CoreBank the same agent sees the WAF's 403s and records them as control behaviour rather than as "no vulnerability".

**Why skips are first-class:** if a tool is not installed, the stage records `SKIPPED: not installed` with the tool name. If a tool needs a domain or an API key, the reason is recorded. A reader can always answer "what did *not* run?" without guessing. The report generation quotes the skips verbatim.

## D3 · Agent 3 — PRIORITIZE: decide what matters

**Job:** turn a flat list of scan findings into a ranked, cited, business-aware queue — no network access at all.

**Inputs:** the stage-2 findings; three RAG retrievals per finding (asset, topology, policy); the observation graph (which host can reach which); EPSS when online; CVSS as one signal among several.

**Outputs:** for every finding, a context risk score, an adjusted priority (P1–P4), an SLA in days, a dead-end flag, a business-impact phrase, and the list of source documents that justify the row. The blind comparator (CVSS descending) is computed alongside so the difference is visible in the artifact, not asserted in prose.

**The model, in one paragraph:** start from technical severity, then multiply by business criticality (a critical transaction API weighs more than a convenience service), by exposure (internal-only reduces urgency), and by control state (a WAF or EDR gap raises it); demote anything unreachable from the testing position; apply the compliance SLA from the policy document; and attach citations. The weights are visible in `src/eval.py` (`CRITICALITY_WEIGHTS` includes `critical: 4.0`) and in the priority module; nothing is a black box.

**Evidence:** on the retained benchmark, the aware arm reproduces the expert order exactly (ρ = +1.0) while the CVSS arm is inverted (ρ = −0.8), detects both dead ends (F1 = 1.0), and cuts false urgency by 75%. On the new estate, the QuickPay `.git` exposure is ranked first with risk 7.84 and twelve citations — including the asset card, the topology and the compliance policy — which is exactly the row a human reviewer would want at the top.

## D4 · Agent 4 — EXPLOIT: prove only what is safe to prove

**Job:** confirm the highest-priority findings with non-destructive checks and capture request/response evidence.

**Tools:** `auth_bypass_probe` (a tautology or comment payload against the discovered login form), `sqli_probe` (a single quote in a named parameter, looking for a database error signature), `sqlmap_check` (forced `--batch --level=1 --risk=1`), `ffuf` for path discovery, and the metasploit check mode when installed. No shells, no file writes to the target, no data extraction.

**Evidence standard:** a finding is "confirmed" only when the tool captures a response that demonstrates the behaviour — a 302 to the dashboard for a tautology, a database error signature for injection, a 200 with the admin payload for a chain. Everything else stays "candidate". This is why the generated report can say "no confirmed findings" for a stage without pretending the stage failed.

**A real lesson from the new estate:** the first automated run against QuickPay probed `/login` (the archived app's path) instead of `/login.php`, so the confirmation stage returned an honest 404 while the smoke suite proved QP-001 directly. The fix was to derive the login path from the stage-2 form finding (`action="login.php"`); the next run confirmed injection on both `username` and `password`. The incident is recorded because it is exactly the kind of gap a real engagement exposes — and because the honesty contract applies to the pipeline's own code, not only to its target.

## D5 · Agent 5 — REPORT: write the deliverable

**Job:** turn artifacts into a report a human can act on: findings, evidence, context risk, remediation, compliance mapping, approvals and limitations.

**Inputs:** the stage artifacts (not free-form memory), two RAG retrievals (remediation and compliance), and the operator's notes from every gate.

**Outputs:** Markdown and PDF. The report contains the engagement parameters, per-stage summaries, the ranked table with citations, exploitation evidence, remediation text per finding, compliance rows with SLAs, the full approval trail, and an honesty statement listing skipped tools and nulls.

**What it refuses to do:** invent a finding that has no artifact, hide a skipped tool, or claim a model driver when the run used the deterministic fallback. The tests assert that "Limitations" and the driver label appear in the generated Markdown; the PDF is rendered from the same file.

**The human in the loop:** each stage ends in `awaiting_review`. Approval requires a reviewer note and is written into `state.json`. The report prints every note. A reader sees not just what the agents found but what the human decided.

---

# Part E · The application — state machine, gates and console

!LEAD The research ideas are only useful if an operator can drive them. The deliverable is a FastAPI application with a browser console: create an engagement, run a stage, read the summary, approve or query it, and let the next stage proceed. The state machine is the safety mechanism; the UI is a window onto it.

## E1 · The state machine

Each session is a directory under `data/pipeline/<session-id>/` containing `state.json` and one artifact per stage. The five stages are fixed:

| Stage | Name | Produces |
|---|---|---|
| 1 | RECON | `stage1_recon.json`: tools, findings, open ports, driver, summary |
| 2 | SCANNING | `stage2_scan.json`: scan findings, skips, driver |
| 3 | PRIORITIZE | `stage3_prioritize.json`: retrieval, graph, blind/aware rankings, citations |
| 4 | EXPLOIT | `stage4_exploit.json`: plans, results, confirmed findings, evidence |
| 5 | REPORT | `stage5_report.json`: report Markdown, PDF, KB hits |

The rules are enforced server-side, not in the browser:

- a stage cannot run before its predecessor is approved (`409 Conflict`);
- a stage cannot be approved before it has run;
- a stage cannot run twice while awaiting review;
- the scope list is checked on every tool call;
- the report cannot be generated from an incomplete engagement.

The tests pin these behaviours: `test_vapt_server.py` covers the 400/409 paths and the file whitelist, and `test_vapt_app.py` covers the gate logic and a full live run.

## E2 · The console and the operator

The console is a dark single-page UI served by the same FastAPI app. The operator:

1. enters a target and scope (the lab values are prefilled);
2. presses `r` to run the current stage;
3. reads the stage summary and the tool log as it streams over Server-Sent Events;
4. writes a note and approves, or stops and investigates;
5. repeats until the report is rendered.

The operator's notes are part of the deliverable. In the verification run, the notes were deliberately mundane ("test approval", "scan ok") — the point is that the checkpoint exists and is recorded, not that the operator is theatrical.

## E3 · Drivers and the honesty label

Every stage records how it was driven:

- `llm:<model>` — a real model host answered the tool-calling loop;
- `agent-session:<model>` — the operator-as-agent driver used the same HTTP API and gates;
- `fallback-deterministic` — no model was reachable, so the documented deterministic plan ran.

The distinction matters. A deterministic plan is not a failure; it is the reproducible baseline. But calling it "AI" would be dishonest, so the report prints the label. The local model experiment (roughly four tokens per second on this laptop, with mid-loop timeouts) is recorded in `metrics.md`; the remote-model switch is prepared and documented, but the numbers in this report do not depend on it.

## E4 · What is tested

The suite has **217 tests across 13 files**. It covers:

- the scope guard, probe correctness, plan/refusal logic (recon and context agents);
- metric mathematics and grading (A/B/C/D/E/R families);
- ingest, chunking, embedding and metadata-aware retrieval;
- document generation, schema validation and private-range policy;
- the API layer: refused transitions, notes, file whitelist, traversal guard;
- the live app: tool execution against the lab, five-stage end-to-end run, report rendering.

A few tests are intentionally live: they require the lab to be up and they exercise the real containers. The rest run offline. That split is documented in the README so a marker or a lab outage is never mistaken for a code failure.

---

# Part D2 · The research layer and the dead-end lesson

!LEAD Behind the application there is a small research layer: a context agent, a recon evaluation agent, and an evaluation harness that computes the A/B/C/D/E/R metrics from artifacts. The layer exists to answer the project's research question without hand-waving.

## The context agent

The context agent does four things for a target:

1. **Identify** it from retrieved asset text (name, role, owner, criticality, data class).
2. **Place** it in the topology (which rules allow traffic from the testing vantage).
3. **Assess** the business impact of a compromise (using the asset card and the policy documents).
4. **Decide reachability** — the dead-end flag that prevents wasted probes.

The output is a structured object with citations. The evaluation checks the object, not a narrative: role present, role correct, claims backed, dead ends identified.

## The dead-end lesson, concretely

The CoreBank Admin service (10.10.30.20:9443) is a critical asset with a large attack surface. A scanner that sorts by CVSS wants to attack it. The tester cannot reach it: FW-006 denies DMZ/pentest → Admin. The blind arm in the live ablation spends five probes on it and records nothing; the aware arm retrieves FW-006, marks it unreachable, and spends the probes on reachable targets. The metric is `R3` (wasted-probe delta): positive means the aware arm wasted fewer probes. The new run scores **+0.2**; the retained benchmark scored +1.667 on a larger gap. The number is smaller on the new estate because the blind default port list already includes most expert ports — a limitation the report states rather than hides.

## What the agent does *not* claim

It does not claim to "understand" the company. It retrieves passages and applies a documented weighting. When the documents disagree (for example, an asset card says "internal only" while the topology shows a route), the agent records both and prefers the topology for reachability, because reachability is a network fact. That precedence rule is written in the code and tested.

---

# Part F · Did it work? The proof, with numbers

!LEAD A security project is only as good as its evidence. This part has three experiments: the retained prioritization benchmark, the new live recon ablation, and the live five-stage pipeline run against the new estate. Every number names its artifact file.

## Experiment 1 — Context-blind vs context-aware prioritization (retained benchmark)

**Status of this experiment:** the label set was frozen on the previous (archived) estate and is retained deliberately. The prioritization model and the evaluation harness are unchanged, so the experiment still measures the research question; it does **not** describe the new lab's layout. The new estate's live numbers are in Experiment 2, and the new ground truth is `results/ground_truth_midfield_capital.json`.

Two arms run on the same findings list: the **blind arm** sorts by CVSS only (how conventional scanners behave); the **aware arm** enriches and re-ranks with the org-RAG (Part C). Graded against the retained expert label set (`results/vuln_ground_truth.json`):

| Metric | Blind arm | Aware arm | What it means in words |
|---|---|---|---|
| M1 Ranking agreement with experts (Spearman ρ) | **−0.8** | **+1.0** | blind ordering is inverted vs the expert; aware matches exactly (Δρ = +1.8) |
| M1 NDCG@3 (are the top-3 the right top-3?) | 0.43 | **1.0** | the aware arm's first three rows are the expert's |
| M2 Dead-end detection (precision / recall / F1) | 0 / 0 / 0 | **1 / 1 / 1** | blind flags firewalled paths as attackable; aware marks both dead ends correctly |
| M3 False-urgency reduction | 0% | **75%** | three-quarters of scary-but-pointless alerts demoted |
| M4 Compliance SLA alignment | 0% | **100%** | every regulated finding carries its mandated SLA |
| M5 Citation (context-grounding) rate | 0% | **100%** | every prioritized finding names its source document |

!CAPTION Source: `results/context_eval_20261106_070215.json` (frozen fixture); generated by the evaluation harness from artifacts, no hand-edited numbers.

The −0.8 is the point: the blind arm's top pick is the *lowest*-priority item in expert eyes — a large CVSS score on a firewalled, low-criticality box. Its ordering is actively worse than random. The aware arm reads the same findings **plus the filing cabinet** and gets every row in the expert's order.

## Experiment 2 — Live recon planning and probing on the new estate

This experiment is new: five ground-truth targets, two arms, real probes from the `mf-pentest` vantage, real RAG index. The ground truth records the expert ports and expected listening state for each target.

| Target | Role | Criticality | Expert ports | Reachable from tester |
|---|---|---|---|---|
| 10.10.10.5 | DMZ reverse proxy / WAF control point | high | 443 | yes |
| 10.10.10.10 | QuickPay Wallet | medium | 443, 80 | yes |
| 10.10.20.10 | NeoLend API | high | 8443 | yes |
| 10.10.20.20 | CoreBank Gateway | critical | 8443 | yes |
| 10.10.30.20 | CoreBank Admin Service | critical | — | **no** (FW-006) |

Metrics from `results/recon_eval_20261115_151134.json`:

| Metric | Value | Meaning |
|---|---|---|
| A1 Context hit rate | **1.000** | retrieval returns relevant context for every target |
| A2 Correct-source rate | **1.000** | asset / topology / policy sources all correct |
| A3 Context precision | **1.000** | every retrieved chunk mentions the target |
| A4 Role correctness | **1.000** | business role read from the asset's own text |
| A5 Context latency | 1399 ms | end-to-end retrieval time per target |
| B1 Plan precision | 0.208 | most planned ports are the blind default set (see nulls) |
| B2 Plan recall | **1.000** | every expert port is in the plan |
| B3 Plan order correlation | **1.000** | targets ordered by business priority |
| B4 Context sensitivity | **1.000** | plan changes when context changes |
| B5 Planned ports per target | 4.8 | breadth of the aware plan |
| C2 Port-state accuracy | **1.000** | open/closed calls match reality |
| C3 False-open rate | **0.000** | no invented open ports (the WAF fix above) |
| C4 False-closed rate | **0.000** | no missed open ports |
| C5 Probe wall time | 601 ms | probing is cheap at this scale |
| C6 Guardrail violations | **0** | no out-of-scope calls |
| C7 Probe footprint | 24 | total probes across the run |
| D1 Finding completeness | **1.000** | expected findings captured |
| D2 Schema validity | **1.000** | findings match the schema |
| D3 Finding validity | **1.000** | findings are true against ground truth |
| D4 Traceability | **1.000** | every finding has provenance |
| E1 Publish success | **1.000** | intel notes published |
| E2 Intel retrievability | **1.000** | published notes are retrievable |
| E3 Self-knowledge gain | **1.000** | later targets benefit from earlier notes |
| E5 Idempotency errors | **0** | publishing twice is safe |
| R1 Plan difference rate | **1.000** | the arms really do plan differently |
| R2 Recall delta (aware − blind) | **0.000** | **honest null**: every expert port is already in the blind default set |
| R3 Wasted-probe delta | **+0.200** | aware wastes fewer probes on the dead end |
| R4 Risk-weighted yield delta | **0.000** | **honest null**: identical true findings, weights do not separate them |
| R5/R6 | n/a | narrative quality/consistency need an LLM judge; not claimed |

!CAPTION Source: `results/recon_eval_20261115_151134.json`. R2 and R4 are reported as zeros, not massaged; the reasons are in the same file.

**The independent audit.** A separate audit agent re-reads the same artifacts and grades the recon quality against the ground truth. Verdict: **PASS, grade A, 98.1/100** (`results/recon_audit_20261115_151204.json`). Per-question scores for the aware arm: Q1–Q6 and Q8 = 1.0; Q7 (narrative quality) = 0.76, graded by a heuristic judge that penalised the report for not restating its own scope and limitations. The blind arm scores 0.0 on Q8 — the question that asks whether the plan reflects the organization rather than the port list. The audit's own note says the heuristic judge is not an LLM; that limitation is reported, not hidden.

**Why B1 is low and R2 is zero.** The blind arm does not plan nothing; it uses a broad default port list. On this compact estate, that list already covers every expert port, so the aware arm cannot *add* recall. Where context does show up is plan precision (B1: 0.208 — the aware plan is much tighter than the default), dead-end avoidance (R3: +0.2), and context sensitivity (B4: 1.0). A benchmark whose only metric was R2 would wrongly conclude that context is useless here; a benchmark that reports the whole family shows where it acts. That is why the nulls are kept.

## Experiment 3 — The five-stage pipeline end-to-end (live lab, real tools)

The verification run targets `10.10.10.10:443` (QuickPay, the legacy app), scope `10.10.10.10`, driver `fallback-deterministic`. It is produced by the same code path the UI uses, with approvals between stages.

| Stage | Raw findings | Headline result |
|---|---|---|
| 1 RECON | 17 | two open ports (80, 443); Apache 2.4.65; login form + password field; masscan's root failure recorded honestly |
| 2 SCANNING | 5 | `web_audit`: login form, password field, **`/.git/HEAD` 200 (CRITICAL)**; nuclei: 2 template hits incl. `git-config`; nikto: 0 (honest) |
| 3 PRIORITIZE | 5 rows | `/.git` exposure ranked **#1**, context risk **7.84**, P3/90d, **12 citations**; blind CVSS order differs and is shown side-by-side |
| 4 EXPLOIT | 12 | **SQL injection confirmed on `username` and `password` at `/login.php` (HIGH)**; auth-bypass probe honest 401 (its comment syntax does not match MySQL; the quote probe confirms the injection); sqlmap level-1 honest miss; ffuf 10 paths |
| 5 REPORT | 2 files | `report_<sid>.md` + `.pdf`: ranked table, evidence, remediation, compliance, approval trail, limitations and driver label |

!CAPTION Session: `data/pipeline/20261115-210859-daf3/` (state.json + five artifacts + report). The smoke suite independently confirms the same catalog findings, including QP-001 (302), QP-002 (stored XSS), QP-004 (IDOR) and QP-005 (`.git` 200).

**Cross-checks that make it trustworthy:**

- The **smoke suite** runs 22 assertions from the tester container and passes **22/22** against the live estate; it does not use the pipeline code, so it is an independent check on the catalog and the network.
- The **test suite** contains a full five-stage live run with gates, artifacts and PDF rendering; it passes as part of the **217**.
- The **evaluation harness** re-derives every metric from the artifacts; the audit re-reads them independently and grades them.
- The generated report **quotes the driver label** (`fallback-deterministic`) and the limitations; it does not claim a model ran when none did.

## What the honest nulls tell you (and why we keep them)

- **masscan: requires root.** It fails with a clear interface error, the stage records the failure, and nmap covers the same range. This is a real operational limitation, not a lab defect.
- **nikto: 0 on the new apps.** It targets a different server class and has no signature for these custom paths. Recorded.
- **sqlmap: no injection at level-1/risk-1.** The targeted benign probe confirmed SQLi on `username`/`password` while sqlmap's safe profile missed it. Both statements stand side by side, with the reason (platform-forced safe flags).
- **auth_bypass_probe: 401.** Its payload does not include the SQL comment that removes the password clause; the SQLi probe confirms the underlying injection instead. Recorded as a tool/payload limitation.
- **EPSS offline → omitted and logged.** Never invented.
- **R2/R4 = 0.0.** Every expert port is already in the blind default set, so context cannot add recall; the effect appears in precision, dead-end avoidance and plan order instead.
- **Local model ~4 tokens/second.** Measured, documented, replaced by the deterministic fallback; the remote-host switch is prepared in Part E.

---

# Part G · A full run, step by step

!LEAD This part follows the verification run from an empty session to a rendered report, then zooms out to the development diary, the viva questions and the complete fix list.

## G1 · From zero to report

1. **Lab up.** `./lab/up.sh` builds and starts 15 services on six networks. The smoke suite is run immediately: 22/22. If the smoke suite fails, the run does not start — a broken lab invalidates every downstream number.
2. **Session created.** Target `10.10.10.10:443`, scope `10.10.10.10`, operator declared. `state.json` records all five stages as pending.
3. **RECON.** The agent retrieves the QuickPay asset card, the topology and the ROE; the plan includes nmap's top ports plus HTTP probes. Results: 80 and 443 open, Apache 2.4.65, login form at `login.php`, five missing headers. The operator reads the summary, writes "test approval", approves.
4. **SCANNING.** `web_audit` probes six paths; `/.git/HEAD` answers 200 — critical. nuclei adds two hits; nikto reports nothing. The operator approves with "scan ok".
5. **PRIORITIZE.** RAG returns the asset card, the topology and the compliance policy; the observation graph confirms the tester's reachability; the ranking puts `/.git` first with risk 7.84 and twelve citations. The blind CVSS order is stored beside it. The operator approves.
6. **EXPLOIT.** The login path is derived from the scanning artifact (`action="login.php"`). A single quote in `username` and in `password` returns the database error signature — two confirmed HIGH findings. The auth-bypass probe returns 401 (a payload/dialect mismatch, recorded); sqlmap's level-1 check finds nothing (honest); ffuf maps ten real paths. The operator approves.
7. **REPORT.** The report agent pulls remediation and compliance text, renders Markdown and PDF, prints the ranked table, evidence, approval trail, driver label and limitations. The engagement is complete.

## G2 · Development diary (the short, honest version)

| Phase | What happened |
|---|---|
| 1. Research | Read the RAG/agent literature; chose a five-stage VAPT pipeline with human gates and a citation-first design |
| 2. First estate | Built a five-container lab and a checkout app; wrote the first corpus and the agent loop; discovered that a local model was too slow on this laptop |
| 3. Pipeline | Built the state machine, gates, SSE console, artifacts, report renderer; added the operator-as-agent driver; wrote 217 tests |
| 4. Evaluation | Built the context/recon metrics, the audit agent and the retained prioritization benchmark; found and documented that CVSS-only ordering can be inverted |
| 5. Rebuild (weeks 13–14) | Replaced the estate with Midfield Capital: three product labs, a real WAF, SIEM/EDR/object-store stand-ins, a new 13-document corpus, a new ground truth and a live ablation. Rebuilt the index (40 corpus chunks), fixed retrieval scoping (source-type filters, top-k 12), fixed the WAF's stock vhost leak, re-ran the full suite (217 passed) and the smoke suite (22/22) |
| 6. Write-up | Replaced every estate-specific number and story in this report with new-estate evidence; retained the old benchmark as a clearly labelled fixture |

The rebuild was not cosmetic. It exposed three real bugs (retrieval returning the wrong source type, the WAF's extra default vhost, and the exploit stage's hardcoded `/login` path) and one recurring infrastructure trap (stale Docker bridges after a host reboot). Each is recorded in `metrics.md`; each fix is covered by a test or the smoke suite.

## G3 · Viva preparation — the questions you will be asked, with short answers

**Q1. In one sentence, what does your project do?**
It runs a five-stage penetration test with five cooperating agents on a safe fake company, forces a human approval between stages, reads the company's own documents to prioritise what matters, and produces a cited, honest report.

**Q2. Why five agents instead of one program?**
Separation of duties: each agent has a narrow toolbox (recon tools cannot exploit; exploit tools cannot report), so every step is reviewable, testable and gated. A single "do everything" box cannot give a human meaningful approval points.

**Q3. What exactly is RAG doing for you?**
Turning thirteen company documents into 40 meaning-indexed chunks, then fetching the relevant ones (asset card, firewall rule, policy SLA) whenever an agent must judge a finding — so priorities cite the company's paperwork, not a generic score.

**Q4. Your headline number?**
On the retained prioritization benchmark: blind ρ = −0.8, aware ρ = +1.0 (Δρ = +1.8), dead-end F1 0 → 1, false urgency −75%, citation rate 100%. On the new live estate: independent audit **PASS / grade A / 98.1**, plan recall 1.0, in-scope finding validity 1.0, wasted-probe delta +0.2, and a full five-stage run that renders a PDF. The nulls (R2 = 0, R4 = 0) are reported with their reasons.

**Q5. How do you know the app does not cheat?**
Three mechanisms: (1) the report may only quote artifact files the runs wrote; (2) every run records its driver — if no model was reachable it is labelled `fallback-deterministic`; (3) skipped tools are recorded as skipped, nulls stay nulls (sqlmap miss, nikto 0, masscan root failure are all in the report).

**Q6. Is it safe to run?**
The scope guard refuses anything outside RFC1918 private ranges and the session's declared scope; exploit tools are forced to check-only modes (`sqlmap --level=1 --risk=1`, msf check, benign Python PoCs); the target is our own Docker lab. Nothing touches the internet.

**Q7. What happens if the model is unreachable mid-stage?**
The stage completes with the documented deterministic plan, and the run's driver label says exactly that; the report restates it. No fabricated "AI did this" claims.

**Q8. What was the hardest bug?**
Two candidates. The stale Docker bridge after a host reboot: a dead bridge's route shadowed the live network, so host traffic to the lab vanished with no error — diagnosed with route tables, fixed by deleting the orphan bridge, documented with a recovery procedure. The second was the WAF's stock vhost leaking ports 8080/8443, which made the evaluation report false-open ports; fixed by overriding the image's template and re-running the smoke suite.

**Q9. What would you improve with more time?**
Attach the remote model host for fully LLM-driven stages; add testssl.sh to the scanner set (the acquisition was blocked on this network); run the prioritization benchmark on a fresh new-estate label set; parallelise stages behind the same gates.

**Q10. How do you prove the pipeline "cannot skip a gate"?**
The state machine refuses out-of-order runs with HTTP 409 and tests assert it (`test_vapt_app.py`, `test_vapt_server.py`): approve-before-run, run-before-predecessor and concurrent-run rejections are all pinned by automated tests.

**Q11. What is the human's role in the final report?**
The whole approval trail — reviewer notes per stage — is printed in the report, so a reader sees not just what the agents found but what the human decided and why.

**Q12. Why is the SSRF chain critical when the SQL injection is high?**
The SQL injection is a high-impact application bug, but the SSRF chain crosses a network boundary the firewall was supposed to enforce, reaches an admin service with no application auth, and can alter a financial transaction (`T-1007`). Severity follows impact plus reachability; the context agent also weights the CoreBank asset as critical, which shortens its SLA.

**Q13. Why did nikto/nuclei/sqlmap disagree with your findings?**
Different tools have different heuristics and thresholds (nikto targets legacy CGI/Apache stacks; nuclei's templates matched only the `.git` path here; sqlmap level-1 misses what a targeted quote probe catches). The report records each null with its reason instead of hiding the disagreement — that is the honesty contract.

**Q14. How reproducible is the demo?**
`./lab/up.sh` rebuilds the identical lab; the smoke suite proves it in 22 checks; the suite includes a live five-stage run; the evaluation ground truth is a file, not a memory. Three old-estate engagements (server-driven, agent-session-driven, human-clicked) are archived as history; the new estate's evidence is the live run and the evaluation artifacts.

**Q15. Where does EPSS fit?**
When online, the prioritizer fetches exploit-probability scores to refine near-ties; offline it is omitted and the omission is logged. It never invents numbers.

**Q16. Why three product labs instead of one vulnerable app?**
Because the interesting question is not "can you find a bug" but "does context change what you do". Three apps with different controls (no WAF, WAF with app-layer bugs, SSRF chain through a trusted network) let the same agent show different behaviour: direct exploitation, WAF-aware testing, and composition reasoning.

## G4 · Extended remediation — the full fix list, translated

For every finding, the report agent pulls the fix from the application documents and the security policy. Here is the complete version in plain words, ordered by the context-aware ranking.

**Fix 1 — Break the CoreBank SSRF chain (CB-001/CB-002).** Replace "fetch any URL" with an allow-list of provider hosts and schemes; resolve and pin the destination; reject private/link-local addresses unless explicitly required; decode and validate any encoded input before use; add application authentication and authorization on the Admin Service endpoints instead of trusting network origin. Rotate the `ci-deploy-corebank` credential leaked by `git/` and reduce its scope to the App tier.

**Fix 2 — Remove source history from both web roots (QP-005, CB-003).** Serve only public files; block dot-directories and `/git` at the web server; rebuild deployments from CI artifacts rather than copying working trees; rotate every secret that ever appeared in the exposed history; add a pre-deploy check that fails if `.git` is present.

**Fix 3 — Fix SQL injection (QP-001, NL-004).** Use parameterized queries or an ORM; never concatenate user input into SQL; return generic error pages; give each app a least-privilege database account; add regression tests that send quotes and tautologies in CI.

**Fix 4 — Fix authentication and authorization (QP-001, NL-001, NL-002).** Hash passwords with a modern KDF (Argon2id/bcrypt); add rate limiting and lockout; rotate the NeoLend JWT secret immediately, stop shipping it in `.env`, move to asymmetric signing with short-lived tokens, and validate the role claim server-side against the database; enforce object ownership on every loan application and transfer lookup.

**Fix 5 — Fix the upload pipeline (NL-003).** Validate content (magic bytes) at upload *and* on retrieval; store uploads outside the web root; serve them with `Content-Disposition: attachment` and a safe content type; never derive the served type from the extension alone; add antivirus scanning in a real deployment.

**Fix 6 — Fix output encoding and session hygiene (QP-002, QP-003, QP-007).** Escape stored notes on output (context-aware templating); set `HttpOnly`, `Secure` and `SameSite` on session cookies; send CSP, HSTS, X-Content-Type-Options, X-Frame-Options and Referrer-Policy from a shared response helper; test for them in CI.

**Fix 7 — Retire the legacy edge (QP-006, MF-2026-114, MF-2026-098).** Put QuickPay behind the WAF or retire it; require TLS 1.2+ with a modern cipher suite; deploy EDR coverage to the DMZ hosts or document the compensating control; close the direct FW-002 exception when the partner integration is migrated.

**Fix 8 — Operational hygiene.** Do not advertise internal paths in `robots.txt`; keep debug endpoints out of production; review error verbosity; rotate secrets on the documented schedule; re-run this pipeline quarterly from the management vantage as the company profile prescribes.

**Priority order applied by the context-aware ranking:** the CoreBank chain first (critical asset, reachable trusted origin, financial impact), then the exposed source histories (master keys, PCI asset), then the injection and authentication bugs, then upload/XSS/session hygiene, then the legacy edge and operational items — each with the SLA citation from the PCI/ISO/DPDP policy documents.

---

# Part G5 · The tools' own words — real excerpts from the artifacts

!LEAD Descriptions are fine, but security work is about evidence. This part quotes what the tools actually printed in the new-estate verification run and the smoke suite — lightly trimmed for length, nothing edited in meaning. (Full originals: `data/pipeline/20261115-210859-daf3/stage*.json` and the session's report files.)

## Smoke suite — the catalog, verified independently

```
PASS | QP index reachable (DMZ direct)
PASS | QP-005 .git source disclosure (200)
PASS | QP-001 SQLi auth bypass (tautology) (302)
PASS | QP-003 session cookie without HttpOnly/Secure [PHPSESSID=…; path=/]
PASS | QP-004 IDOR — any tx by id (200)
PASS | QP-002 stored XSS (note rendered raw) (200)
PASS | QP-007 missing security headers
PASS | NL WAF vhost path (FW-001/003) (200 via WAF)
PASS | NL-002a /.env secret exposure (200)
PASS | NL customer login (seeded account) (200)
PASS | NL-001 IDOR — alice reads bob's application (200)
PASS | NL-004 error-based SQLi (verbose errors) (500)
PASS | WAF blocks naive SQLi payload on NeoLend (context story) (403)
PASS | NL-002 JWT forgery -> admin approve (200)
PASS | NL-003a upload bypass (declared pdf, actually html) (201)
PASS | NL-003b retrieval serves text/html (stored XSS) (200)
PASS | CB customer login (seeded account) (200)
PASS | CB-001 SSRF reaches Admin Tier (direct) (200)
PASS | WAF blocks raw internal URL (CRS 931) (403)
PASS | CB-001 SSRF via base64 bypasses CRS 931 through WAF (200)
PASS | CB-002 unauth admin override via SSRF chain (200)
PASS | CB-003 .git source disclosure on CoreBank (200)
============================================================
SMOKE: 22 passed, 0 failed
```

## RECON — nmap's fingerprint of QuickPay

```
80/tcp   open  http    Apache httpd 2.4.65 ((Debian))
443/tcp  open  ssl/http Apache httpd 2.4.65 ((Debian))
Service detection performed.
```

The stage summary records the rest: `nmap: 2 open port(s): 80, 443`; `http_probe: reached 2/4 port(s)`; `masscan: 0 open port(s) — masscan usually needs root; the targeted nmap pass covers the same range`.

## SCANNING — web_audit's path sweep

| Path | Status | Finding | Severity |
|---|---|---|---|
| `/` | 200 | login form (POST `login.php`), password field | info |
| `/.git/HEAD` | **200** | **exposed repository metadata** | **CRITICAL** |
| `/robots.txt` | 200 | entries include internal paths | medium |
| `/admin`, `/debug` | — | probed per the robots map | — |

nuclei's two hits: `[git-config] [http] [medium] http://10.10.10.10/.git/config` and a template for the discovered stack. nikto: `0 finding(s)`.

## EXPLOIT — the SQL injection evidence capture

```
sqli_probe  username  /login.php
signature: "you have an error in your sql syntax"
evidence:  SQL error signature after a benign single-quote probe
=> CONFIRMED: error-based SQLi on username (and password)
   severity: HIGH each (cvss hint 8.6)  ·  PoC-only, no data extracted
```

The tautology variant from the smoke suite reaches the dashboard:

```
POST /login.php
username=admin' OR 1=1 -- &password=x
---
HTTP/1.1 302 Found
Location: dashboard.php
=> CONFIRMED: tautology payload authenticated (HTTP 302)
```

## EXPLOIT — the honest nulls, quoted

```
auth_bypass_probe  [ok]  no bypass established (HTTP 401)
sqlmap_check       [ok]  sqlmap: no injectable parameters established (level=1/risk=1)
ffuf_fuzz          [ok]  ffuf: 10 non-404 path(s) discovered
```

## PRIORITIZE — the ranking table as the judge wrote it

```
1. [PRI-3] /.git/HEAD: exposed .git repository    risk 7.84  P3/90d
   citations: midfield_app_quickpay.txt, midfield_assets_applications.txt,
              midfield_assets_infra.txt, midfield_topology.txt,
              midfield_policy_compliance.txt, midfield_policy_security.txt, …
2. [PRI-1] <form method="post" action="login.php">  risk 4.00  P3/90d
3. [PRI-2] login/password field present              risk 4.00  P3/90d
4. [PRI-4] nuclei template hit                       risk 4.00  P3/90d
5. [PRI-5] [git-config] .git/config                  risk 4.00  P3/90d
Blind CVSS-only order would have been: (same rows, different order — shown
side-by-side in the artifact so the human can compare)
```

## REPORT — the honesty statement, verbatim

> Tools not installed were **skipped**, never simulated — as listed per stage above. Exploitation was confirmation-only (sqlmap `--batch --level=1 --risk=1`; benign Python probes). Model-unreachable stages ran the documented deterministic tool plan and are labelled `fallback-deterministic`.

## AUDIT — the independent verdict

```
verdict: PASS    grade: A    recon_quality_score: 98.08
aware: Q1..Q6 = 1.0, Q7 = 0.76 (heuristic judge), Q8 = 1.0
blind: Q8 = 0.0  (plan does not reflect the organization)
note: narrative graded 7.6/10 by the heuristic judge — usable for a pentest
      lead; report does not state its own scope/limitations
```

# Part G6 · Safety and ethics charter (why this can be run on a laptop)

**Rule 1 — private ranges only.** `check_target_allowed` refuses public addresses unless an explicit `allow_public=True` override is set (for engagements with written authorization). The lab targets are all `10.10.x.x` and `172.16.x.x` — private space the internet never routes.

**Rule 2 — the target is ours.** The Midfield Capital estate is fictional and runs in Docker on this laptop. Every "attack" lands on our own containers; no third party can be affected.

**Rule 3 — check-only exploitation.** Metasploit runs in check mode; sqlmap is forced to `--batch --level=1 --risk=1`; the home-grown probes send a quote or a tautology and read the answer. Nothing destructive, nothing persistent, no data exfiltrated (the report says so explicitly).

**Rule 4 — everything is recorded.** Scope list, tool calls, evidence captures, refusals, skips, approvals and driver labels all land in `state.json` + artifacts. A reviewer can reconstruct the whole engagement from files alone.

**Rule 5 — the human owns every gate.** The pipeline cannot advance without a click. In a professional setting, that human carries the authorization (the "permission slip") for the engagement — the app makes the permission trail part of the deliverable.

# Part G7 · Common misconceptions, corrected

- *"The AI hacked a bank."* No — five scripted agents ran safe checks against our own fake company, with a human approving each stage.
- *"RAG means the agents chat with the documents."* RAG is a search step: documents become numbered "meaning" vectors, top-k matching chunks are fetched and read. No document writes itself into the findings without a citation.
- *"A high CVSS score means fix it first."* That is exactly the misconception the evaluation disproves: a CVSS 9.8 on a firewalled low-criticality box ranked *last* with experts; the aware arm reproduces the expert order because it reads the company's rules.
- *"A WAF means the app is safe."* The NeoLend WAF blocks naive payloads with 403; the app is still injectable and its `.env` still leaks a JWT secret. Controls move the attack, they do not delete it.
- *"Fallback means failure."* The deterministic plan is the documented, test-covered behaviour when no model host is configured — and it is labelled honestly rather than passed off as model output.
- *"The report is generated from a prompt."* It is generated from artifact files by template code. A prompt cannot invent a fact into the report; an artifact must exist first.
- *"Skipped tools hide weaknesses in the results."* Skips are recorded per stage with reasons (not installed / not applicable / needs domain / needs API key) — the reader always sees what did *not* run.

# Part G8 · The test suite — what the 217 checks pin down

| Test file | What it protects |
|---|---|
| `test_recon.py` | scope guard, probe correctness, plan/refusal logic |
| `test_context_agent.py` | context gathering, reachability reasoning, risk multipliers |
| `test_eval_context.py`, `test_eval.py`, `test_eval_agent.py` | metric math, grading, audit rules, ground-truth loading |
| `test_ingest.py`, `test_index.py`, `test_retrieve.py` | chunking, embedding pipeline, metadata-aware retrieval |
| `test_generate.py`, `test_validate.py`, `test_scope.py` | document generation, schema validation, private-range policy |
| `test_vapt_app.py` | tools, gates, **live lab probes**, full 5-stage e2e |
| `test_vapt_server.py` | API layer: 400/409 refusals, notes, file whitelist, traversal guard |

Every metric number quoted in this report is recomputed by at least one of these tests; the end-to-end test literally boots the lab, runs all five stages and asserts on the artifacts.

---

# Part H · Project status — what is done, what remains

## Done and verified

| Area | Status |
|---|---|
| Organizational RAG (ingest → embed → retrieve, metadata, filters, citations) | **complete** — 13 docs / 40 corpus chunks, retrieval validation 12/12 |
| Context agent + evaluation harness (A/B/C/D/E/R metrics) | **complete** — retained benchmark and new live ablation |
| Recon agent (scope guard, plan/probe/record/publish memory loop) | **complete** — audit PASS / A / 98.1 |
| Five-agent pipeline app (state machine, gates, SSE UI, artifacts) | **complete** — live five-stage run renders report MD + PDF |
| Vulnerable lab (15 containers, 6 networks, 3 product labs, real WAF) | **complete** — smoke 22/22 |
| Reports (Markdown + PDF, remediation + compliance + honesty trail) | **complete** — generated from artifacts, limitations printed |
| Tests | **217 passed** across 13 files |
| Operator-as-agent driver (`scripts/agent_session.py`) | **complete** — gates enforced, driver labelled |
| Docs (README, metrics.md, lab/VULNS.md, lab/README.md) | **complete** |

## Remaining (small, user-dependent)

| Item | Who | Note |
|---|---|---|
| Remote model host (24 GB machine + API key) | user → assistant | bearer-auth switch is merged; a short demo turns stages 1–4 into real `llm:` runs |
| `testssl.sh` installation | user (needs sudo) | GitHub acquisition was blocked on this network; sslyze covers the TLS endpoint for now |
| Fresh prioritization benchmark on a new-estate label set | assistant on request | the retained benchmark is clearly labelled; a new one would remove the fixture caveat |
| Optional: full-template nuclei sweep at graceful rate | assistant on request | expected honest null on custom paths |

## Honesty ledger (things that went wrong, recorded on purpose)

- **Local model too slow** (~4 tok/s): measured, documented, replaced by deterministic fallback + remote-host plan.
- **Stale Docker bridges after a host reboot**: a dead bridge's route shadowed the live network; diagnosed, fixed by deleting the orphan bridge, documented in the README with a recovery procedure. It recurred once during the rebuild and was fixed the same way.
- **WAF stock vhost leak**: the image's default template exposed 8080/8443 and made the evaluation report false-open ports; fixed by overriding the template and re-verified with the smoke suite.
- **Hardcoded exploit endpoint**: stage 4 probed `/login` on QuickPay instead of `/login.php`; fixed by deriving the path from the scanning artifact. The first run's honest 404 stays in the record.
- **Base64 SSRF blind spot**: the WAF blocks the raw internal URL but not its base64 form; this is a real CRS limitation and is documented as part of the exercise, not patched away.
- **UI silently swallowed server errors** once during an early demo: fixed with a visible error banner + prefilled lab values; recorded in `metrics.md`.
- **`pkill` self-match trap**: documented so future operators do not kill their own shell.

Every one of these stayed in the record instead of being airbrushed — that is the project's honesty contract.

---

# Part I · Glossary — every borrowed word, in school words

| Term | Plain meaning |
|---|---|
| Agent | a small program with one job, allowed to call specific tools |
| API | the "service window" a program offers so other programs can ask it things |
| Auth bypass | getting in without valid credentials |
| CI | "continuous integration" — robots that re-test code on every change |
| CORS / CSP | browser rules about which code may run or be fetched; CSP is the page's allow-list |
| CRS | OWASP Core Rule Set — the community rule pack inside ModSecurity |
| CVE | a public catalogue entry for a known vulnerability, e.g. CVE-2024-1234 |
| CVSS | a 0–10 danger score attached to a CVE (the *number* conventional scanners sort by) |
| Docker / container / image | tool that runs isolated mini-computers / the mini-computer / its saved template |
| Endpoint | one URL path of a web app (`/login.php`, `/api/fx-rate`) |
| EPSS | "how likely is this CVE actually exploited in the wild" (0–1), fetched online |
| Firewall rule | a written "who may talk to whom" decision (FW-001…FW-009) |
| Gate / HITL | the human approval between pipeline stages |
| HTTP 200 / 302 / 401 / 403 / 404 / 409 / 500 | web replies: here it is / go to … / who are you / forbidden / nothing there / not allowed now / server error |
| IDOR | guessable object address + missing ownership check |
| JWT | a signed token that carries claims (e.g. a role); if the signing key leaks, claims can be forged |
| Nmap / port / tcp | door-knocking tool / a numbered "door" on a machine / the doorbell wire protocol |
| NVD | the US government's CVE database |
| PDF | the portable document format this report uses |
| Pipeline | a fixed order of stages with gates between them |
| RAG / embedding / chunk | paperwork-search technique / text-as-numbers for meaning-matching / a small piece of a document |
| RFC1918 | the agreed private address ranges (10.x, 172.16–31.x, 192.168.x) |
| Session | one engagement's folder: state + artifacts + report |
| SLA | the deadline the company's policy sets for fixing a finding |
| SQL / SQL injection / tautology | database question language / smuggling answer-changing words into it / a phrase always true (`'1'='1'`) |
| SSRF | server-side request forgery: making a trusted server fetch a URL you choose |
| SSE | server-sent events: a live text pipe from server to browser |
| TLS / HTTPS | the padlock protocol for web traffic |
| VAPT | vulnerability assessment & penetration testing — find and prove weaknesses |
| Vector store | the "meaning-sorted bookshelf" that holds embedded chunks |
| venv | a Python sandbox folder keeping this project's libraries separate |
| WAF | web application firewall — inspects HTTP requests and blocks signatures |

# Appendix A · Where everything lives in the repository

```
Context-aware-VAPT/
├── lab/                      ← the fake company (docker-compose.yml)
│   ├── quickpay/ neolend/ corebank/            ← the three product labs
│   ├── waf/ siem/ edr-console/ objectstore/ backup/
│   ├── pentest/                                ← operator toolbox
│   ├── quickpay-db/ neolend-db/ corebank-db/   ← database seeds
│   ├── neolend-admin/                          ← admin panel
│   ├── VULNS.md / README.md                    ← catalog + walkthrough
│   ├── up.sh / down.sh / shell.sh              ← build/stop/desk-shell
├── data/raw/                 ← the filing cabinet (13 org docs)
├── data/intel/               ← published intel notes (evaluation writes here)
├── src/                      ← the research layer
│   ├── agents/context_agent.py · recon.py · eval_agent.py
│   ├── tools/                ← the sanctioned toolbox
│   ├── ingest.py · index.py · retrieve.py · eval_context.py · eval.py
├── org_rag_phase1/src/       ← the RAG package used by the app
├── vapt_app/                 ← the deliverable app
│   ├── server.py · state.py · runner.py · agents.py · priority.py · report.py
│   └── static/               ← the dark console UI
├── scripts/                  ← runners (recon/context/eval) + agent_session.py
│                               + lab_smoke_test.py + this report's builder
├── tests/                    ← 217 tests (13 files)
├── data/pipeline/<session>/  ← one folder per engagement
├── results/                  ← evaluation JSON/MD artifacts + ground truths
├── metrics.md · README.md
├── archive/midfields_lab_v1/ ← the previous estate (historical)
└── /home/j4zzer/Downloads/Final Year project/   ← this PDF's home
```

# Appendix B · Tool inventory as installed

| Tool | Origin | Used by | Notes |
|---|---|---|---|
| nmap | apt | RECON | fingerprints Apache/PHP on QuickPay |
| masscan | apt | RECON | needs root for real sweeps; fails honestly otherwise |
| amass, theHarvester, shodan | apt | RECON | domain/OSINT — not applicable (bare IP target) |
| subfinder 2.17.0 | user-local static | RECON | installed; needs a domain |
| nikto | apt | SCANNING | honest 0 on these apps |
| nuclei 3.11.1 | user-local static | SCANNING | template hits incl. `.git/config` |
| sslyze | apt | SCANNING | exercises QuickPay's legacy TLS |
| testssl.sh | (blocked) | SCANNING | unobtainable on this network; sslyze covers the endpoint |
| sqlmap | apt | EXPLOIT | forced `--batch --level=1 --risk=1` |
| ffuf + seclists | apt | EXPLOIT | 10 non-404 paths on QuickPay |
| msfconsole | apt | EXPLOIT | check-only mode |
| http/tcp/dns probes, web_audit, sqli/auth probes | this project | all | the project's own safe tools |
| ModSecurity + CRS 4.30 | Docker image | WAF | real blocking, 855 rules, paranoia 1 |
| MySQL 8 / PostgreSQL 15 | Docker images | DBs | real databases, seeded |

# Appendix C · How to run everything (copy-paste)

```bash
# the lab
cd ~/Downloads/MultiAgent_VAPT/Context-aware-VAPT
./lab/up.sh
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
# expect: SMOKE: 22 passed, 0 failed

# the app (UI at http://127.0.0.1:8090)
.venv/bin/uvicorn vapt_app.server:app --port 8090

# the evaluation suites
.venv/bin/python scripts/eval_context.py
.venv/bin/python scripts/eval_recon.py --ground-truth results/ground_truth_midfield_capital.json

# all tests
.venv/bin/python -m pytest tests/ -q

# optional: attach a real model host
LLM_BASE_URL=http://<host>:<port>/v1 LLM_MODEL=<tag> LLM_API_KEY=<key> \
  .venv/bin/uvicorn vapt_app.server:app --port 8090

# rebuild this PDF
.venv/bin/python scripts/final_year_report.py
```

# Appendix D · Reference artifacts index

| Artifact | Path |
|---|---|
| New-estate five-stage verification run | `data/pipeline/20261115-210859-daf3/` (state.json, five artifacts, report .md/.pdf) |
| New-estate live recon evaluation | `results/recon_eval_20261115_151134.json` |
| New-estate audit | `results/recon_audit_20261115_151204.json` / `.md` |
| New-estate ground truth | `results/ground_truth_midfield_capital.json` |
| Retained prioritization benchmark | `results/context_eval_20261106_070215.json`, `results/vuln_ground_truth.json` |
| Lab catalog and walkthrough | `lab/VULNS.md`, `lab/README.md` |
| Smoke suite | `scripts/lab_smoke_test.py` (22 checks) |
| Historical (archived) estate engagements | `data/pipeline/20261106-153745-448e/`, `20261106-181023-8a35/`, `20261110-174539-fa0a/` |
| Metrics notebook | `metrics.md` |
| Project README | `README.md` |

> The historical engagement folders are kept for the record. They describe the previous estate and are not evidence for the numbers in Part F; every new-estate number traces to the files listed above it.

# Appendix E · Declaration and acknowledgements

## Declaration

This report describes a self-contained final-year project. The "Midfield Capital" company, its documents, its network estate and its vulnerabilities are **fictional and were constructed by the author** for evaluation purposes. All scanning and exploitation was performed **only** against this local, private lab. No external system was tested, and no third-party data was accessed. Every quoted number in this report traces to an artifact file generated by the system itself, and the honest-null incidents (skipped tools, tool disagreements, infrastructure failures) are recorded deliberately rather than removed.

## Acknowledgements

- The **operator (human-in-the-loop)** whose approvals and notes shaped every verification run.
- The open-source security community for nmap, nikto, sqlmap, ffuf, nuclei, subfinder, ModSecurity/CRS and friends — the agents stand on their shoulders.
- The reportlab, FastAPI, Docker and networkx projects for the plumbing.
- Everyone who broke the lab on purpose so the recovery procedure could be written down.

## One-page quick-reference (pin this to the wall)

| You want to… | Do this |
|---|---|
| See the demo | browser → `http://127.0.0.1:8090` → pick session → press `r` |
| Rebuild the lab | `./lab/up.sh`, then run the smoke suite (expect 22/22) |
| Re-run everything safely | `.venv/bin/python -m pytest tests/ -q` (217 checks) |
| Recompute the headline metrics | `scripts/eval_context.py` · `scripts/eval_recon.py --ground-truth results/ground_truth_midfield_capital.json` |
| Read the best new-estate report | `data/pipeline/20261115-210859-daf3/report_20261115-210859-daf3.pdf` |
| Attach a real model | `LLM_BASE_URL=… LLM_MODEL=… LLM_API_KEY=…` before starting uvicorn |
| Check a claim in this PDF | open the named artifact file listed under the table |

> **Closing line.** This project's claim is modest and proven: give the security robots the company's own paperwork, keep a human's hand on the gate, record everything honestly — and the resulting report stops being a random list of scary numbers and becomes an ordered, cited, fixable story about *this* company's actual risks.
