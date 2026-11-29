%%COVER%%
%%TOC%%

# Executive summary

!LEAD This report reviews the work completed on the context-aware agentic VAPT framework between August and November 2026. The project set out to test a narrow claim: that organizational context — asset value, network reachability, policy obligations and prior findings — can make an automated penetration test rank and plan better than a CVSS-only scanner, without weakening scope control or human oversight. The framework is built, running against a purpose-built lab, and backed by live evaluation evidence.

- **Built.** A five-stage agent pipeline (RECON → SCANNING → PRIORITIZE → EXPLOIT → REPORT) in a FastAPI application, with a hard human approval gate between stages, a shared organizational RAG, and code-level scope controls.
- **Lab.** Fifteen Docker containers across six networks reproduce a fintech estate with a real OWASP CRS WAF, three product labs of increasing difficulty, and deliberately planted findings.
- **Verified.** 217 automated tests pass, the 22-check lab smoke suite passes from the tester's vantage, and a live five-stage run against QuickPay produced confirmed SQL injection evidence and Markdown/PDF reports.
- **Measured.** The live ablation scores 1.000 on context quality, plan recall and ordering, recording accuracy, and the memory loop; the independent evaluation agent returns PASS with grade A (98.1/100). Two metrics are honest nulls and are reported as such.
- **Honest.** The default driver is a labelled deterministic fallback because the available CPU-only host cannot run the local model at usable speed; the full LLM path is implemented but not demonstrated end-to-end. The evaluation is one live run over five targets, not a production trial.

# 1 · Introduction and objectives

## 1.1 The problem the project addresses

A conventional vulnerability scanner ranks findings with CVSS. That score answers "how bad is this bug in general?" but not "does this bug matter here, from this position, for this business?" A file-disclosure bug on an unreachable development host and one on an internet-facing payment wallet can share a CVSS score. The scanner sees a large admin-panel attack surface and wants to attack it, even when the firewall denies the tester's network; meanwhile the reachable legacy wallet with no WAF in front carries the real exposure.

The project treats that gap as a **context problem**, not a scanning problem. The context already exists inside an organization — asset inventories, network diagrams, firewall rules, compliance obligations, past findings — but it is written for humans, in documents. The research question is whether retrieval-augmented generation can feed that context to cooperating agents at the moment they plan and rank work.

## 1.2 Objective

Build and evaluate a fully local, human-in-the-loop VAPT pipeline in which every stage retrieves organizational context through one shared RAG interface, cites what it used, and stays inside a session scope enforced in code. Success has four parts: the context must be **retrievable and grounded**; the agents' plans and rankings must **change measurably** when context is enabled; every claim must be **evidence-backed**; and the system must remain **safe and reproducible** by design.

## 1.3 Scope and cut-off of this review

The review covers the completed retrieval layer, the five-agent application, the Midfield Capital lab rebuild, the evaluation harness, verification artifacts and documentation up to 18 November 2026. It deliberately excludes production deployment, real client data, multi-tenant operation and a full-LLM performance benchmark. The companion 46-page technical report remains the detailed implementation reference; this document is the evidence-led review of what stands today.

## 1.4 What "done" means in this project

- **Code and tests.** The path exists, is wired into the application, and has automated coverage — not a notebook prototype.
- **Live execution.** The tools run against the lab from the tester's vantage; unavailable tools are skipped and recorded, never simulated.
- **Evidence artifacts.** Each stage writes JSON; the report cites the artifacts and the operator's approval notes.
- **Documentation.** Lab topology, corpus, evaluation numbers and known defects are written down and consistent.

# 2 · Work completed

## 2.1 Delivered workstreams

| Workstream | Delivered | Evidence | Status |
|---|---|---|---|
| Organizational RAG | 13 source documents, metadata-filtered retrieval, grounded answers with citations | ingest/retrieve/validate; 12/12 PASS | Complete |
| Context and recon evaluation | Ground truth, live ablation, independent evaluation agent, retained benchmark | ground truth, live eval JSON, audit (section 7) | Complete |
| Five-agent pipeline | RECON, SCANNING, PRIORITIZE, EXPLOIT, REPORT with per-stage tool allowlists | `vapt_app/`; stage JSON; report PDF (section 7.4) | Complete |
| Test estate | 15 containers, 6 networks, real CRS 4.30 WAF, three product labs | `lab/`; smoke suite 22/22 | Complete |
| Automated verification | 217 tests across 13 files; 22/22 live smoke checks | pytest summary; lab smoke suite | Complete |
| Operator application | FastAPI UI/API, approval state machine, session list, report download | `vapt_app/server.py`; UI on 8090 | Working demo |
| Documentation | 46-page technical report; updated README and metrics log; this review | 46-page PDF; README; metrics | Complete |

## 2.2 Verification at the cut-off

At the end of the review period the full suite passed **217 tests** and the lab smoke suite passed **22/22** from the `mf-pentest` vantage. A live five-stage run against `https://10.10.10.10:443` (session `20261115-210859-daf3`) exercised the real toolchain: recon found ports 80/443 and the Apache/PHP wallet, scanning found the login form and the exposed `.git` directory, prioritization produced a cited aware ranking with the `.git` exposure first (risk 7.84, P3, 90-day SLA), and exploitation confirmed **error-based SQL injection on both `username` and `password`** at `/login.php` with captured evidence. The report stage generated Markdown and PDF artifacts; that session's stage 5 was still awaiting operator sign-off at the cut-off.


| Check | Result | Evidence |
|---|---|---|
| Offline suite | 217 passed across 13 files | `pytest` |
| Lab smoke | 22/22 checks | smoke suite from `mf-pentest` |
| Five-stage run | 5/5 stages executed; 4 approved; report artifacts generated | session `20261115-210859-daf3` |
| Independent audit | PASS, grade A, 98.1/100 | audit JSON and Markdown |
| Technical report | 46 pages | `Context_Aware_VAPT_Final_Project_Report.pdf` |

Three late defects were found by this verification pass and fixed, which is part of the completed work rather than a caveat:

- The exploit stage now derives the login endpoint from stage-2 evidence instead of assuming a default path; the SQLi confirmation above depends on that fix.
- The report's ranking table now reads the aware ranking (with a fallback to context rows) instead of silently showing the blind order.
- The end-to-end test assertion was tightened to require a CRITICAL/HIGH confirmation naming a concrete parameter and path, so a regression to a guessed endpoint fails the suite.

Demo hardening completed in the same period: the operator UI is branded for the estate, the target is pre-filled with `10.10.10.10:443`, and completed sessions sort first. The lab's stale-bridge failure mode after a host reboot was diagnosed, documented in the README, and cleared by deleting four orphaned bridge interfaces.

## 2.3 How the evidence was reviewed

Every number and claim in this report was checked against an artifact rather than repeated from memory. The reviewer inspected the stage JSON and evidence from the end-to-end session, the live evaluation and audit outputs, the smoke-suite log, the corpus metadata and the technical report. Where a result rests on a single observation, section 7.5 says so; where a metric is a null, it is printed as a null. Both diagrams are generated from committed Graphviz sources, so the topology and pipeline depictions can be regenerated with the same script that built them.

## 2.4 Not yet finished

Three items are open at the cut-off and are treated in section 8: the full LLM-driven run at usable speed, repeated evaluation runs for variance, and final operator sign-off of the demo report stage. None of them invalidates the evidence gathered so far, but none of them is claimed as complete.

!PAGEBREAK

# 3 · Test estate and topology

!LEAD The lab is the experimental instrument. It reproduces the organizational story in Docker: five network tiers plus a cloud VPC, fifteen containers, and firewall behaviour that emerges from network attachment rather than from a simulated table. Every permitted path is an explicit rule; every forbidden path is a missing interface.

!FIGURE:docs/review/figures/midfield_topology.png|Figure 1 — Midfield Capital test estate. Blue edges are permitted named-pair paths; red marks the legacy no-WAF exposure and the SSRF pivot into the Admin Tier; the red dashed edge is the FW-006 dead end that context-aware planning must avoid. The QuickPay database leg is a lab dual-homing detail, not a policy exception.

## 3.1 Network tiers

| Network | CIDR | Hosts | Purpose |
|---|---|---|---|
| DMZ | `10.10.10.0/24` | `mf-waf-01`, `mf-quickpay-01`, `mf-pentest` | internet-facing tier and tester vantage |
| Application | `10.10.20.0/24` | `mf-neolend-api-01`, `mf-corebank-gw-01`, WAF second leg | product APIs behind the WAF |
| Admin | `10.10.30.0/24` | NeoLend admin, CoreBank admin, fraud scoring | internal staff services, named-pair reachable only |
| Data | `10.10.40.0/24` | three databases plus backup | MySQL/PostgreSQL and DR source |
| Management | `10.10.50.0/24` | SIEM, EDR console | operator telemetry, not routable from the tester |
| Cloud / DR | `172.16.0.0/16` | object store, backup and SIEM cloud legs | separate VPC stand-in |

## 3.2 Firewall policy the agents retrieve

| Rule | Path | Decision | Why it matters in this project |
|---|---|---|---|
| FW-001 | Internet → WAF | allow, 443 | only the reverse proxy is published |
| FW-002 | Internet → QuickPay | allow, 80/443 | deliberate legacy gap: direct path, no WAF coverage |
| FW-003 | WAF → App Tier | allow, 8443 | product APIs reachable only through CRS vhosts |
| FW-004 | App Tier → Admin Tier | allow, named pairs | the CoreBank gateway may call the Admin service — the SSRF pivot |
| FW-005 | Internet → Admin Tier | deny | no external path to internal admin |
| FW-006 | DMZ/pentest → Admin Tier | deny | the tester's dead end: high-value but unreachable |
| FW-007 | App/Admin → DB Tier | allow, 5432 | database access stays east-west and named |
| FW-008 | Internet/DMZ → DB Tier | deny | no direct database path from the edge |
| FW-009 | App/Admin → Management | allow, telemetry | SIEM/EDR shipping only |

The policy is not decoration. It is the context that flips a ranking: the CoreBank Admin Service is a critical asset, but FW-006 makes it unreachable from the tester's position, so a probe plan that attacks it is wasted. The same rule set shows the honest path: the reachable CoreBank gateway is a **trusted origin** for that admin service (FW-004), which is exactly the SSRF chain the lab plants. Context does not remove the vulnerability; it explains why the obvious target is a dead end and why the indirect one matters. The corpus in `data/raw/midfield_topology.txt` is the source of truth for these rule IDs, and this review uses that numbering throughout.

## 3.3 What each product lab contributes

QuickPay Wallet is the legacy tier: PHP 8.1, an exposed `.git`, string-concatenated SQL at the login form, and no WAF or EDR. NeoLend is the modern API tier: uploads, an approval workflow, and WAF-fronted endpoints with targeted weaknesses behind valid authentication. CoreBank adds the chained scenario: an SSRF in the gateway and an Admin service that trusts network origin instead of application auth. The planted findings are documented in `lab/VULNS.md`; the smoke suite verifies that each one is reachable and observable from the tester's vantage.

!PAGEBREAK

# 4 · The five agents

!LEAD Each stage is one tool-calling loop with a fixed job and a fixed tool allowlist. Every stage receives the shared organizational RAG, writes a structured artifact, and stops at a human gate before the next stage can run. The design keeps reasoning, execution and approval separate.

!FIGURE:docs/review/figures/pipeline_overview.png|Figure 2 — The pipeline. RAG grounds RECON, PRIORITIZE and REPORT; a hard human gate sits between every pair of stages; scope guard and audit trail are enforced at the tool choke point rather than in prompts.

## 4.1 RECON — discover the surface

The recon agent plans probes from retrieved asset and topology context, then runs real discovery tools: `amass`, `subfinder`, theHarvester and Shodan where configured, `nmap -sV -sC`, masscan and an HTTP/DNS probe substitute. It records hosts, open ports, service banners, headers and DNS facts into `stage1_recon.json`. New intelligence is published back into the RAG so later stages — and later sessions — can retrieve what this run learned.

## 4.2 SCANNING — enumerate weaknesses

The scanning agent selects checks for the services recon actually found. `nuclei`, `nikto`, TLS inspection, an NVD enrichment call and a built-in web audit produce findings with endpoints and evidence into `stage2_scan.json`. Tool availability is honest: if a binary is missing, the stage records `skipped` and continues rather than inventing a result.

## 4.3 PRIORITIZE — apply organizational context

Prioritization is retrieval-heavy and deliberately not a chat summary. The agent issues filtered RAG queries for the asset card, the firewall rule and the relevant policy, builds a NetworkX graph of observations, adds EPSS where available, and scores findings against the context-aware risk model. It also computes a pure-CVSS order as a comparator, so the report can show exactly how context changed the ranking. Dead ends are marked unreachable with the rule that proves it; every priority carries citations into `stage3_prioritize.json`.

## 4.4 EXPLOIT — confirm within limits

The exploit agent is check-only by construction. It may run Metasploit `check`, sqlmap at level 1 / risk 1, `ffuf`, and two benign single-request probes (a quote for SQL errors, one tautology POST for login bypass). Payload modules, database dumps and OS shells are denied in code, not by prompt. Every confirmation captures the request, response and signature into `stage4_exploit.json`. In the reviewed run this stage confirmed both SQLi parameters at `/login.php` without extracting data.

## 4.5 REPORT — turn artifacts into an accountable document

The report stage retrieves remediation and compliance text, then assembles the findings, evidence, rankings and operator notes into Markdown and a reportlab PDF. It cites the corpus documents it used, preserves the approval trail, and does not introduce findings that are absent from the stage artifacts. The output is a report a human can sign, not a model narrative.

## 4.6 The gate and the state machine

Stages move through `pending → running → awaiting_review → approved`. A stage refuses to start until its predecessor is approved, and the server returns HTTP 409 if the rule is violated. Approval requires a run and records the operator's notes; those notes are quoted in the final report. The gate is enforced in the state layer and the HTTP layer, so the UI cannot bypass it.

# 5 · Organizational RAG

The knowledge base is the project's differentiator. Thirteen curated documents describe the estate, the applications, the infrastructure, compliance obligations, the CI/CD stack and the security policies. They are chunked with metadata (source type, business unit, asset criticality, compliance scope, authority level), embedded locally with `all-MiniLM-L6-v2` on CPU, and stored in a persistent ChromaDB collection using cosine distance. The live index held **48 chunks** at the review cut-off, including ten intel chunks published back by the recon loop — evidence that the memory loop is live rather than illustrative.

One interface, `retrieve_org_context()`, serves every agent. It supports metadata filters, source-type scoping and a fallback path, so a policy question and a topology question can hit the same store without mixing corpora. The retrieval validation harness passes 12/12 labeled queries at the project's 0.80 threshold, and the evaluation agent separately scores grounding and correct-source use.

The dead-end example shows why retrieval quality matters more than prompt wording. Asked "what is `10.10.30.20` and can the tester reach it?", the asset retrieval returns the CoreBank Admin card (critical, Admin Tier), while topology retrieval returns FW-006 (DMZ → Admin denied). The prioritization agent combines the two facts: important **and** unreachable from this vantage, therefore a dead end. The target is not deleted from the report; it is recorded as unreachable and excluded from the probe plan. A context-blind baseline does not have that second fact.

# 6 · Application, safety and reproducibility

## 6.1 Operator workflow

The application is a local FastAPI service and web UI on `http://127.0.0.1:8090`. The operator creates a session with a target and scope (for the reviewed demo, `10.10.10.10:443` within `10.10.10.10`), runs one stage at a time, inspects the artifact and evidence, and approves with notes before the next stage unlocks. Sessions persist under `data/pipeline/<session-id>/`, and the list surfaces completed reports first. The same operations are available through the HTTP API and the operator-session script, which runs through the identical tool choke point.

## 6.2 Safety controls enforced in code

- **Scope guard.** Public targets are refused at session creation; every tool call is re-checked at `call_tool` against RFC1918/lab ranges and the session scope.
- **Stage allowlist.** An agent cannot call a tool bound to another stage, even if the model asks for it.
- **Denylists.** nmap script arguments and data directories, sqlmap dump/OS-shell options, and Metasploit exploit/payload modules are blocked; exploitation is confirmation-only.
- **Approval trail.** Stage order is enforced server-side; approvals require a completed run and record operator notes verbatim.
- **Driver honesty.** If the model endpoint is unreachable, the app runs a documented deterministic tool plan and labels the run `driver=fallback-deterministic` — same tools, same guard, no fabricated model output. When a model host is configured, the loop speaks the OpenAI-compatible API and labels the driver with the model tag.

## 6.3 Reproducing the evidence

```bash
# 1. Lab (15 containers, 6 networks)
cd lab && ./up.sh
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
# expected: SMOKE: 22 passed, 0 failed

# 2. Application
.venv/bin/uvicorn vapt_app.server:app --port 8090

# 3. Automated verification
.venv/bin/pytest -q          # expected: 217 passed
.venv/bin/python scripts/build_review_figures.py
```

## 6.4 Driver status, stated plainly

The default demo runs on the deterministic fallback because the available CPU-only laptop cannot serve a tool-calling model at usable speed. A local qwen2.5 3B experiment did run the loop and chose tools purposefully, but prompt processing fell to roughly four tokens per second and the run degraded mid-stage to the labelled fallback. That result is recorded rather than hidden. A faster local or LAN model endpoint can be attached with three environment variables; the tool-reduction path (`_compact_for_llm`) is already in place, so the full LLM loop is a host change, not a redesign.

# 7 · Evaluation results

## 7.1 Method

The new-estate evaluation runs inside the lab from the frozen `mf-pentest` vantage. Five targets are scored against a written ground truth: the WAF, QuickPay, NeoLend, the CoreBank gateway and the unreachable Admin service. The live ablation compares an aware arm (RAG context enabled) with a blind arm across 24 probes, using context-quality, planning, recording, memory and ranking metrics. An independent evaluation agent audits the run with Q1–Q8 questions. A retained fixture from the earlier estate is kept as secondary evidence but is not mixed into the live numbers.

## 7.2 Live metrics

| Metric | Value | Reading |
|---|---|---|
| A1–A4 context quality | 1.000 each | grounded answers, expected sources, role match including the Admin service |
| B1 default-port baseline overlap | 0.208 | the blind default list is intentionally broad; overlap is low by design |
| B2 plan recall / B3 plan order | 1.000 / 1.000 | every expert port planned; expert ports ordered first |
| B4 plan difference rate | 1.000 | every target's plan changes when context is enabled |
| C2 port-state accuracy / C3 false opens / C4 misses | 1.000 / 0 / 0 | 24 live probes, no invented ports |
| D1–D4 recording | 1.000 each | every probed claim is evidence-backed |
| E1–E3 memory loop | 1.000 each | published intel is indexed, retrievable and used |
| R1 plan difference / R3 wasted-probe delta | 1.000 / +0.200 | the aware arm plans zero probes on the FW-006 dead end; the blind arm wastes five |
| R2 recall delta / R4 risk-weighted yield | 0.000 / 0.000 | honest nulls: expert ports are already in the blind default set |
| Evaluation agent audit | PASS, grade A, 98.1/100 | Q1–Q6 and Q8 = 1.0; Q7 = 0.76; blind control Q8 = 0.0 |

## 7.3 What the numbers support

The evidence supports a careful claim. Context does not make the toolchain find more ports in this estate, because the blind default list already covers them; that is exactly why R2 and R4 are null, and the report does not dress them up. What context changes is **plan composition, dead-end avoidance and the justification attached to each priority** — B4 and R1 are 1.000, and R3 shows a real but modest +0.2 probe saving on the five-target run. The retained benchmark from the earlier estate shows a larger separation (dead-end F1 = 1.0, false-urgency reduction 75%, citation coverage 100%, rank correlation moving from −0.8 to +1.0), but it is reported separately because the estate and ground truth differ.

The audit result matters as much as the metric table. An independent evaluation agent, given the artifacts rather than the authors' narrative, returns PASS with 98.1/100. The weakest check is Q7 at 0.76 — the audit's own evidence-strength question — which is a fair signal that some claims rest on single observations. The blind control scores 0.0 on Q8, confirming the audit distinguishes context-aware from context-blind behavior rather than rewarding effort.

## 7.4 End-to-end evidence from the reviewed run

| Stage | Evidence recorded |
|---|---|
| RECON | 17 findings: ports 80/443, Apache 2.4.65 / PHP 8.1.34, five missing security headers, DNS record |
| SCANNING | 5 findings including the login form, password field and `/.git/HEAD` exposure; nuclei/nikto executed |
| PRIORITIZE | 5-item aware ranking; `.git/HEAD` first at risk 7.84, P3, 90-day SLA, cited to asset and app documents |
| EXPLOIT | 2 confirmed HIGH findings: error-based SQLi on `username` and `password` at `/login.php`, evidence captured |
| REPORT | Markdown + PDF generated from stage artifacts and compliance retrieval; stage 5 awaiting operator sign-off |

## 7.5 Validity and limits

This is one live run over five targets on one host. It is sufficient to demonstrate that the mechanism works and that the numbers are computed from real probes, not to establish statistical generality. The fallback driver means the evaluation measures the deterministic planner plus RAG, not the full LLM loop; the toolchain is real, but model-choice variance is not represented. Tool availability (for example, no `testssl.sh` on this network) changes coverage between environments and is recorded as skipped. These limits are stated here and again in section 8 rather than buried.

!PAGEBREAK

# 8 · Defects and limitations

| Area | Limitation | Impact | Handling at the cut-off |
|---|---|---|---|
| Model driver | CPU-only host runs the local model at ~4 tokens/s; default demo uses the labelled fallback | full LLM tool-selection loop not demonstrated end-to-end at speed | remote OpenAI-compatible endpoint supported; fallback always labelled; structured tool feed merged |
| Evaluation scale | 5 targets, 24 probes, one live run | no variance estimate; weak statistical power | reported as a demonstration, not a benchmark; repeated runs are the next step |
| Metric sensitivity | B1 overlap 0.208; R2/R4 null | recall-style metrics cannot separate the arms on this estate | nulls reported; the informative signals are plan composition and dead-end avoidance |
| Lab fidelity | Docker bridges, simulated internet, dual-homed DB legs | not a production network; some paths are lab simplifications | policy model and corpus stay consistent with the documented estate; dual-homing is labelled |
| Exploit scope | check-only; no post-exploitation or data extraction | impact chains are inferred, not demonstrated | deliberate safety boundary enforced in code; SQLi confirmation captures error evidence only |
| Tool availability | `testssl.sh` unavailable; nuclei/nikto vary by host | coverage differs across environments | skip-if-missing with honest `skipped` records; `sslyze` covers TLS on the new estate |
| Documentation | an earlier technical-report draft renumbered firewall IDs relative to the corpus; lab README misplaced the QuickPay DB-leg note | risk of inconsistent citations | this review uses the corpus IDs; the README note is corrected, and the technical-report table is being aligned |
| Distribution | local UI, filesystem session store, no authentication | not multi-user or production-ready | localhost-only demo; API surface kept small; deployment is out of scope |

!PAGEBREAK

# 9 · Conclusion, next steps and artifacts

The project meets its objective at lab scale. The framework is end-to-end: context is ingested and retrieved with citations, five agents execute distinct roles through real tools, every stage stops at a human gate, scope is enforced at the tool choke point, and the output is an evidence-backed report. The evaluation supports the central claim in a qualified form: organizational context measurably changes planning and prioritization, eliminates the FW-006 dead-end probes, and produces cited justifications, while the recall metrics remain honest nulls on this estate.

The most important next step is not more features; it is **stronger evidence**. A faster model host would let the full LLM loop run end-to-end and be measured against the fallback. Repeated runs and additional targets would turn single observations into distributions. A second estate would test whether the context effect generalises beyond the scenario it was designed around. On the engineering side, the remaining documentation inconsistency should be closed and the submission package assembled with the artifacts below.

| Next step | Purpose |
|---|---|
| Attach a faster local/LAN model endpoint and run the full LLM loop | measure model-driven tool selection, not only the deterministic fallback |
| Repeat the live ablation and add targets | establish variance and external validity |
| Align the technical report's firewall table and rebuild | one consistent rule numbering across all deliverables |
| Harden packaging: pinned environment, seed data, one-command demo | reproducibility for a reviewer who is not the author |

- **Source repository** — project root: agents, RAG, application, tests, lab and evaluation scripts.
- **Test estate** — `lab/`: compose file, service images, planted findings (`VULNS.md`) and smoke suite.
- **Organizational corpus** — `data/raw/`: 13 documents with metadata sidecars.
- **Live evaluation** — `results/recon_eval_20261115_151134.json`: aware/blind ablation metrics.
- **Independent audit** — `results/recon_audit_20261115_151204.json`: Q1–Q8 scores and verdict.
- **End-to-end session** — `data/pipeline/20261115-210859-daf3/`: stage JSON, evidence and report MD/PDF.
- **Diagrams** — `docs/review/figures/`: topology and pipeline `.dot` sources with rendered PNGs.
- **Technical report** — `Context_Aware_VAPT_Final_Project_Report.pdf`: 46-page implementation reference.