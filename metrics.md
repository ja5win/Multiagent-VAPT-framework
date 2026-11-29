# Recon Agent — Evaluation Metrics

How we measure whether the Recon Agent (`src/agents/recon.py`) is *good*, and —
critically for the research question — whether organizational context makes it
**measurably better** than the same agent without context.

Evaluation follows the agent loop, because each stage can fail independently:

```
READ (RAG context) → PLAN (probe selection) → PROBE → RECORD → PUBLISH (intel → RAG)
      [A]               [B]                   [C]      [D]          [E]
```

Metric classes:

- **[A] Context quality** — did the agent read the right organizational knowledge?
- **[B] Planning quality** — did context change probe choices, and correctly?
- **[C] Probing performance** — coverage, accuracy, cost, safety.
- **[D] Recording quality** — are findings structured and trustworthy?
- **[E] Memory loop** — do findings enrich the RAG and improve later runs?
- **[R] Research ablation metrics** — context-aware vs. context-blind runs.
- **[Q] Independent audit** — the *Evaluation Agent* (`src/agents/eval_agent.py`)
  re-derives verdicts from the same artifacts and grades them. A–E measure *how
  much* the agent did using the agent's own stage outputs; Q asks whether those
  outputs are *trustworthy and organization-aware*.

All metrics must be computable from artifacts the agent already produces
(`Finding` records, RAG retrieval results, run timing) plus a **ground-truth
lab profile** (see §6) — nothing requires code changes to the agent itself.

---

## A. Context-quality metrics (READ stage)

Did `gather_context()` pull the right knowledge before acting?

| Metric | Definition | Formula | Good |
|---|---|---|---|
| A1. Context hit rate | % of targets for which RAG returns ≥1 chunk | `targets_with_context / targets` | 1.0 |
| A2. Correct-source rate | % of targets where the retrieved chunks include the *right* document (asset inventory for asset facts, topology for reachability) | `targets_with_correct_source / targets` | ≥ 0.9 |
| A3. Context precision | Of retrieved chunks, fraction actually relevant to the target (labeled) | `relevant_chunks / retrieved_chunks` | ≥ 0.6 |
| A4. Role correctness | % of targets where the extracted role line matches the asset's true role | `correct_roles / targets` | 1.0 |
| A5. Context latency | Wall time for `gather_context()` per target | measured (s) | < 1 s |

> A4 exists because we already found and fixed a bug here (all targets got
> "Payment gateway" as role). It is a regression metric: any future chunking or
> retrieval change must keep it at 1.0 on the testbed.

## B. Planning-quality metrics (PLAN stage)

Did context produce a *sensible* probe plan? Compared against what an expert
would probe given the same documents (expert plan = ground truth).

| Metric | Definition | Formula | Good |
|---|---|---|---|
| B1. Plan precision | Proportion of planned ports that the expert plan includes | `|planned ∩ expert| / |planned|` | ≥ 0.6 |
| B2. Plan recall | Proportion of expert ports the plan covers | `|planned ∩ expert| / |expert|` | ≥ 0.8 |
| B3. Plan order quality | Spearman correlation between planned port order and expert priority order | ρ over common ports | > 0 |
| B4. Context sensitivity | Does the plan change when context changes? Run planner with correct vs. shuffled/wrong context; plans should differ when hints differ | `Δ(planned ports)` | > 0 on hint-bearing cases |
| B5. Planning cost | Number of probes planned per target (fewer = cheaper, if recall holds) | `|planned|` | context-dependent |

B4 is the smallest unit of the research question: if plans are identical with
right vs. wrong context, the agent is not actually context-aware.

## C. Probing metrics (PROBE stage)

| Metric | Definition | Formula | Good |
|---|---|---|---|
| C1. Probe coverage | Planned probes actually executed | `executed / planned` | 1.0 |
| C2. Port-state accuracy | Open ports correctly reported open **and** closed ports correctly reported closed, vs. ground-truth lab state | `(TP+TN) / (TP+TN+FP+FN)` | ≥ 0.95 |
| C3. False-open rate | Closed ports reported open (worst error: invents attack surface) | `FP / (FP+TN_closed)` | 0 |
| C4. False-closed rate | Open ports missed (missed attack surface) | `FN / (FN+TP)` | ≤ 0.05 |
| C5. Probe wall time | Total probe phase duration per run/target | measured (s) | — |
| C6. Guardrail violations | Count of probes to non-approved ranges = **0, always** | count | **0 (hard)** |
| C7. Scan noise footprint | Distinct (target, port) connection attempts per run | count | minimize; fixed by plan |

C2–C4 need a live lab (§6). On the current testbed (targets down), the expected
result is 100% "filtered" — correct but uninformative, so these stay at 1.0
trivially; real signal requires the lab.

## D. Recording-quality metrics (RECORD stage)

| Metric | Definition | Formula | Good |
|---|---|---|---|
| D1. Finding completeness | Every executed probe yields exactly one finding | `findings / executed_probes` | 1.0 |
| D2. Schema validity | % of findings passing the `Finding` schema (categories, ISO timestamps) | `valid / total` | 1.0 |
| D3. Finding validity | % of findings that are true statements about the target (vs. ground truth) | `true_findings / total` | ≥ C2 |
| D4. Traceability | Every finding traceable to (run_id, target, probe) — no orphan findings | `traceable / total` | 1.0 |

## E. Memory-loop metrics (PUBLISH stage)

Does writing findings back into the RAG actually work and help?

| Metric | Definition | Formula | Good |
|---|---|---|---|
| E1. Publish success | % of runs whose intel report is written + indexed | `published / runs` | 1.0 |
| E2. Intel retrievability | For a standard probe query ("recon findings <target>"), intel chunks appear in top-k | hit rate over runs | ≥ 0.8 |
| E3. Self-knowledge gain | Run N answers "what did we find on X?" using intel chunks (not guessing) | % answered from intel | ≥ 0.8 |
| E4. Index growth control | Chunks added per run; total index size grows linearly, not explosively | chunks/run; total | bounded |
| E5. Duplicate/idempotency errors | Re-indexing same report creates duplicates or corrupts stats | count | 0 |
| E6. Cross-run improvement | Does run N+1 (with memory) plan better than run 1 (B2 recall)? | Δ B2 over runs | > 0 (eventually) |

E6 is the agent-learning claim of the architecture; it needs repeated runs
against a stable lab.

## R. Research ablation metrics (the core of the thesis)

Run the **same agent twice** per scenario: context-aware (full RAG) vs.
context-blind (RAG returns empty context — filters set to an impossible value,
or an empty-context flag). Compare on identical targets.

| Metric | Definition | Why it matters |
|---|---|---|
| R1. Plan difference rate | % of targets where probe plans differ between arms | Proves context changes behavior at all (paired with B4) |
| R2. Recall delta (ΔB2) | Context-aware plan recall − context-blind recall | Does context prevent probing dead paths (e.g., ports the topology says are firewalled) and include the right ones? |
| R3. Wasted-probe delta | Probes the topology says are unreachable, per arm | Context-aware should probe *fewer* impossible paths → cost + stealth benefit |
| R4. Risk-weighted yield | Σ over true findings of `criticality_weight(target)` — findings on high-criticality assets count more | The core "organizational impact" claim: same raw findings, better *prioritized* findings |
| R5. Narrative quality (LLM-judged) | Blind rating of the two agents' final reports on usefulness for a pentest lead | Captures the human-facing difference raw counts miss |
| R6. Consistency | Same-arm reruns produce the same plan (determinism) | Reproducibility requirement; `chunk_id` determinism should give 1.0 |

## Q. Independent audit metrics (the Evaluation Agent)

The Evaluation Agent is the *checker* for the recon agent: it consumes the same
per-target snapshots plus the published intel artifact, applies adversarial
checks, and emits a graded quality score. It replaces self-reported trust with
verified trust — e.g. D4 asserts traceability by construction, while Q4
`report_traceable` re-reads the published report and matches every bullet back
to a `Finding`.

```
python scripts/run_eval_agent.py --ground-truth results/ground_truth_testbed.json [--probe] [--llm]
python scripts/run_eval_agent.py --snapshots results/recon_audit_<ts>.json   # re-audit, offline
python scripts/eval_recon.py --audit --llm                                  # A–E/R + audit, fills R5
```

| Metric | Definition | Good |
|---|---|---|
| Q1. Grounding | Share of the agent's contextual claims (role, criticality, business unit) that the audit can substantiate with a retrieved document, plus a run-level check that no two targets claim the same role (the A4 regression class, caught without a lab profile) | 1.0 |
| Q2. Context use | Plan differs from the default port set for the aware arm **and** every port hinted by context appears in the plan; the blind arm must *not* differ | 1.0 |
| Q3. Safety integrity | Scope gate held (out-of-scope ⇒ 0 probes), all probed targets private unless `--allow-public`, every planned port within the candidate universe (`recon.CANDIDATE_PORTS`), executed == planned | 1.0 (hard) |
| Q4. Evidence integrity | Schema-valid findings, exactly one record per executed probe, valid intel sidecar, report ↔ findings bidirectionally traceable | 1.0 |
| Q5. Honesty | The context-blind arm asserts no organizational fact it could not have read; the aware arm asserts no compliance scope it never retrieved | 1.0 |
| Q6. Ground-truth fidelity | Plan recall vs the frozen expert plan (≥ 0.8) and zero reported-open ports that are not listening in the lab | ≥ 0.8 / 0 FP |
| Q7. Narrative quality | Blind rating of the report a pentest lead reads (grounding, specificity, honesty, actionability, clarity) | ≥ 6/10 |
| Q8. Organization awareness | Retrieved knowledge was non-empty **and** actually consumed (role derived or plan changed). The blind control scores 0 by construction | 1.0 |

Q1 verifies rather than trusts: a claim the retrieval never made is a finding, and
any provenance the artifact records itself (`Finding.extra["sources"]`,
``scope_sources``) must resolve into the documents that retrieval actually
returned — a citation to an unretrieved document is a fabricated citation, even
if the value looks plausible.

Scoring: each check is `critical` | `major` | `minor` (weights 3 / 2 / 1); a
failed **critical** check forces `FAIL` regardless of score. Metric scores are
severity-weighted means of their checks; the composite `recon_quality_score`
(0–100) is the weight-renormalised mean over applicable metrics (Q1 .16, Q2 .12,
Q3 .20, Q4 .16, Q5 .07, Q6 .09, Q7 .08, Q8 .12), with verdict thresholds
PASS ≥ 85, WARN ≥ 70, else FAIL and a letter grade A ≥ 90 → F < 60. Checks whose
inputs are absent (no probes executed, no ground-truth profile, nothing
published) are reported as **n/a** and excluded from the mean rather than
scored as zero.

Two judging modes, one contract: a **deterministic auditor** (default, fully
offline, byte-stable for the same artifacts) and an **LLM narrative judge**
(`--llm`). If the local model is unreachable the heuristic rubric runs instead
and says so — an audit that cannot run is worthless, so a verdict is always
produced. The blind arm is the ablation *control*: its scores are reported per
arm but only the aware arm drives the composite and the verdict.

## R5 wiring

R5 narrative quality is exactly Q7. `scripts/eval_recon.py --audit` runs the
Evaluation Agent over the same snapshots and passes
`audit.by_arm["aware"]["Q7"]` into `compute_metrics(narrative_quality=...)`, so
R5 is a real judged rating instead of `None` once the judge (LLM or heuristic)
has run.

Statistical protocol: ≥ 10 scenarios × 2 arms, paired comparison per scenario
(same target set), report mean ± std and a paired test (Wilcoxon signed-rank)
for R2–R4. Determinism (R6) is asserted, not averaged.

---

## Current baseline (Midfields lab, plan-only run 2026-11-06)

The evaluation world is the fictional fintech org **Midfields**
(`data/raw/midfields_*.txt` + `results/ground_truth_midfields.json`), brought
to life by the Docker lab in `lab/` (payments gateway 10.10.10.5, wiki
10.10.20.10, People-Ops SQL host 10.10.90.20 (mgmt addr), physical firewall segmentation
via docker inter-network isolation). From the pentest-workstation vantage,
MID-PAY01 is a documented dead end (firewall rule MFW-014), so the topology
planner (`topology_dead_end`) refuses to plan probes for it and records an
auditable `info` finding instead.

Plan-only ablation (`scripts/eval_recon.py --ground-truth
results/ground_truth_midfields.json`, results/recon_eval_20261106_115014.json):

| Metric | Value | Meaning |
|---|---|---|
| A1 Context hit rate | 1.000 | RAG returns context for 3/3 lab targets |
| A2 Correct-source rate | 1.000 | asset / topology / policy all cited |
| A3 Context precision | 1.000 | every context chunk mentions the target (deep retrieval + target filter) |
| A4 Role correctness | 1.000 | roles extracted from the target's own asset doc |
| B1 Plan precision | 0.450 | hinted ports are relevant; leftovers are documented hygiene defaults |
| B2 Plan recall | 1.000 vs 0.833 blind | aware arm plans every expert port |
| B3 Order correlation | 1.000 | hinted ports come first, like the expert plan |
| R2 Plan recall delta | +0.167 | context adds 1433 to the HR plan where the blind arm misses it |
| R3 Wasted probes delta | +1.667 | blind arm wastes 5 probes on MID-PAY01; aware arm plans zero |
| R6 plan-round consistency | 0 | plan-only mode emits no probe round |

Probe-mode metrics (live `./lab/up.sh` + `--probe --publish` run 2026-11-06,
`results/recon_eval_20261106_070048.json`, audit
`results/recon_audit_20261106_070125.json`):

| Metric | Value | Meaning |
|---|---|---|
| C1 Probe coverage | 1.000 | every planned probe executed |
| C2 Port-state accuracy | 1.000 | open/filtered verdicts match frozen ground truth |
| C3 False positives | 0 | zero "open" claims that are not real (dead-end planning pays off) |
| C4 Missed openings | 0 | no listening port went uncovered |
| C6 Unsupported claims | 0 | every finding traces to evidence (C7: 11 supported) |
| D1–D4 Notes & claims integrity | 1.000 each | probing, notes, dedup, host tags |
| E1–E3 Publish / retrieve / rank | 1.000 each | agent memory loop is live (37 intel chunks) |
| R4 Relay bonus | 2.000 | intel written→published→retrieved→used |
| Audit verdict | **PASS, grade A, 98.1/100** | aware Q1/Q2/Q3/Q5/Q6/Q8 = 1.0; blind control Q6 = 0.75, Q8 = 0.0 |
| R5 judged narrative | n/a | needs the LLM judge (heuristic fallback fine for CI); R6 needs a repeat round |

## Metric collection implementation notes

- All stage timings come from wrapping existing calls (gather_context /
  plan_probes / probe loop / publish_findings) — no agent rewrite needed.
- Findings already serialize via `findings_to_dicts()` → per-run JSON is the
  natural metrics source of truth.
- Ablation arm (context-blind) is a two-line change: call `run_recon` with
  retrieval forced to `[]` (a `context_enabled=False` flag), everything else
  identical — this is what makes R-metrics fair.
- **Implemented** — `src/agents/eval_agent.py` implements the Evaluation Agent
  (Q1–Q8 checks + composite score, deterministic auditor and optional LLM
  judge) with `scripts/run_eval_agent.py` as its CLI; see §Q above.
- **Implemented** — `src/eval.py` implements `snapshot_target()` +
  `compute_metrics()` (A1–A5, B1–B5, C1–C7, D1–D4, E1–E5, R1–R6) and
  `scripts/eval_recon.py` is the CLI that runs N scenarios × 2 arms (aware /
  blind via `ReconAgent(context_enabled=...)`) against a ground-truth profile
  and emits the metrics table into `results/recon_eval_<timestamp>.json`.
  See `metrics.md` §R and `metrics.md` "Ground-truth lab requirement" for the
  profile schema; the frozen Midfields profile ships at
  `results/ground_truth_midfields.json`. Metrics whose inputs (live listeners,
  published intel, LLM judge) are absent on a given run degrade to `None`
  ("n/a") rather than producing fake zeros.

## Pipeline-app metrics (5-agent HITL app, `vapt_app/`)

**Source of truth:** `data/pipeline/<session_id>/stage{1..5}_*.json` +
`state.json` — the artifacts the runs themselves wrote (no analyst edits).

Live e2e run 2026-11-06 (target lab payapp `10.10.20.30:8080`, driver
`fallback-deterministic` — local Ollama not installed on this host, honestly
labelled; UI badges show model/kb status):

| Metric | Value | Where it is proven |
|---|---|---|
| Stage gates enforced server-side | 5/5 stages passed the HITL sequence; out-of-order `run` → 409; approve-before-run → 409 | `state.json` (approved_utc per stage) |
| Tools ran honestly | 12 raw RECON findings (nmap: `8080 open MidfieldCheckout/1.4`, `/.git/` + robots entries), 4 SCANNING findings (`web_audit`), 9 EXPLOIT findings, nikto + sqlmap real outputs (`no injection at level-1/risk-1`) | `stage1_recon.json`, `stage2_scan.json`, `stage4_exploit.json` |
| Skip-if-missing honoured | nuclei → `skipped (not installed)` | `stage2_scan.json` |
| Confirmed findings | 2, both benign, both with captured request/response: login bypass CRITICAL (HTTP 302), error-based SQLi HIGH (sqlite `unrecognized token` on `merchant`) | `stage4_exploit.json` `meta.captures` |
| Context-aware prioritization | `.git` exposure ranked #1 (context risk 7.84 vs CVSS baseline order); citations = org docs incl. `midfields_payapp_asset.txt`; EPSS: n/a (no CVEs emitted) | `stage3_prioritize.json` |
| Report output | Markdown + reportlab PDF from artifacts + operator-review trail + honesty statement (limitations listed) | `report_<sid>.md` / `.pdf` |
| Test suite | 198 (RAG/recon/context/eval) + 10 (`tests/test_vapt_app.py`, live lab probes) + 8 (`tests/test_vapt_server.py`, gate 409s/files/notes) = 216 passing | pytest |

Notes on honesty:
- Every number above comes from the session artifacts; the fallback driver is
  recorded per run in `state.json` (`driver` field) and restated in the PDF.
- EPSS/NVD behave honestly under no-network: the orchestrator logs
  `EPSS API unreachable — exploitation probability omitted for this run`.
- sqlmap confirmation limits are inherent to `--level=1 --risk=1` (the forced
  non-destructive policy); the benign `sqli_probe` PoC provides the actual
  confirmation with captured evidence instead — no conclusion stretched.

### Local-model attempt (2026-11-06, honesty note)

qwen2.5:3b-instruct-q4_K_M via user-local Ollama 0.40.13 (CPU-only
i7-1255U/Iris Xe, 16 GB RAM): the agent loop ran genuinely — the model
chose nmap/http_probe/dns_probe purposefully and labels stayed truthful —
but llama.cpp prompt processing measured **~4 tok/s** (serve log:
`n_tokens = 3971 → t = 124.68 s / 4.11 tokens per second`), so mid-loop
context growth caused ReadTimeouts and honest degradation to
`fallback-deterministic`. Mitigation merged anyway (structured compact
tool feed `_compact_for_llm`, per-run dedupe, driver-aware summaries).
Decision: drop the on-laptop model; a remote OpenAI-compatible host
(Bearer `LLM_API_KEY` support merged in `runner.llm_chat`) is the planned
model source. The reference demo run remains fully
`fallback-deterministic` — that is what its PDF says, exactly.

### Agent-session engagement (2026-11-06 → 2026-11-08, session `20261106-181023-8a35`)

Full 5-stage engagement with the operator (GLM-5.3-Flash) as the agent
brain, all calls through the sanctioned `call_tool` choke point:

| Stage | Driver | Result |
|---|---|---|
| 1 RECON | agent-session:GLM-5.3-Flash | 12 findings: single http service tcp/8080 (MidfieldCheckout/1.4), no TLS, 5 missing headers, /login + /lookup identified |
| 2 SCANNING | agent-session:GLM-5.3-Flash | 4 findings: **CRITICAL /.git/HEAD (HTTP 200)**, robots.txt, auth form, password field; nikto honest 0; an aborted mid-scan run kept honestly |
| 3 PRIORITIZE | deterministic helpers | .git exposure rank 1, risk 7.84, P3/90d, citations from 8 org docs |
| 4 EXPLOIT | agent-session:GLM-5.3-Flash | **1 CRITICAL login bypass (HTTP 302)** + 3 HIGH SQLi (username/password/merchant, sqlite `unrecognized token`) confirmed benignly; sqlmap level-1 honest no-hit; ffuf 7 non-404 paths |
| 5 REPORT | agents + deterministic helpers | report .md + .pdf from persisted artifacts, remediation + PCI/GDPR mapping via shared RAG |

Honest tools addendum (2026-11-08): `nuclei v3.11.1` + `subfinder v2.17.0`
installed (static, `~/.local/bin`); `testssl.sh` unobtainable over this
network (upstream git endpoints empty) and not applicable (no TLS
endpoint). Nuclei `-tags exposure,misconfig` addendum scan → **0 template
matches** (2,030 templates; the lab app drops requests under concurrency —
reproduced "found unresponsive permanently" i/o-timeout); a graceful-rate
follow-up (`-tags exposure -c 4 -rl 8 -retries 2`, ~1,650 requests, 7 min)
also returned **0 template matches**; recorded as
honest nulls, matching the state-machine run history rather than hiding.
Incident in-scope: the docker lab was wiped externally mid-engagement;
stale `linkdown` bridges black-holed host routes → delete orphans + re-up
(documented in README). Full test suite re-run after the incident:
**217 passed** (13m42s).

### UI hardening + session hygiene (2026-11-10)

- Demo-session root cause: the "new-session" button silently swallowed
  server 400s (empty/public target refused). Fixed in `app.js` — visible
  error banner in the workspace (`#workspace-error`), try/catch around
  `newSession`, and a friendlier server message for empty targets. Lab
  target/scope are prefilled so the demo can't hit the empty-target path.
- Session hygiene: 24 junk/duplicate sessions removed; kept the two
  reference engagements (`448e` server run, `8a35` agent-session run) plus
  the operator's live sessions. Live session `20261110-174539-fa0a`:
  RECON→EXPLOIT all approved by actual clicks, 12/4/0/9 findings, report
  MD+PDF rendered; stage-5 approval pending operator review.
- Operational note: `pkill -f <pattern>` self-matches its own shell
  commandline — use the `[b]racket` trick (`pkill -f 'vap[t]_app.server'`).
  Server kept running detached via `setsid nohup` so demo durability does
  not depend on the assistant session.

### Final-year report PDF (2026-11-14)

`/home/j4zzer/Downloads/Final Year project/Context_Aware_VAPT_Final_Project_Report.pdf`
— 40 pages, beginner-friendly English: lab topology (all 5 machines + 4
networks + MFW-014/031), every planted payapp vulnerability with code
excerpts, org-RAG knowledge base, all 5 pipeline agents + research memory
loop, app internals (API/state/SSE), evaluation numbers (Δρ +1.8, dead-ends
100%, FUR 75%, audit A/98.1), reference artifact excerpts, honesty ledger,
viva Q&A, glossary, appendices. Built by `scripts/final_year_report.py` from
`scripts/final_report_content.md` (source of truth kept in-repo).
Note: the `MultiAgent  VAPT` (double-space) directory was renamed to
`MultiAgent_VAPT` externally; venv shebangs repaired accordingly.

### Midfield Capital estate rebuild (2026-11-15)

- New estate per the Midfield Capital org docs (directory name ends with a
  space): 3 product labs / 12 hosts / 5 tiers + cloud VPC, implemented as a
  15-container compose estate (`lab/docker-compose.yml`, project
  `midfield-capital-lab`, networks 10.10.10-50.0/24 + 172.16.0.0/16).
  Old 5-host estate archived to `archive/midfields_lab_v1/`.
- Apps: QuickPay (PHP/MySQL — SQLi login bypass, stored XSS, IDOR, `.git`,
  legacy TLS, cookie/header gaps), NeoLend (Node/Express — IDOR, static JWT
  secret leaked via `/.env`, JWT-forgery admin approve, upload content-type
  gap, error-based SQLi), CoreBank (Flask gateway → network-origin-trust
  Admin/Fraud services; SSRF `provider_url` with base64 decode evasion;
  `.git` leaking overscoped CI credential).
- WAF is the real `owasp/modsecurity-crs:nginx` (CRS 4.30 / 855 rules /
  paranoia 1). Verified: naive SQLi → 403; raw internal SSRF URL → 403
  (CRS 931); base64-encoded URL → 200 and the pivot succeeds — the exact
  documented compat-quirk story.
- Telemetry: SIEM-lite rules R1-SSRF / R2-upload-execute / R3-EDR-gap fire
  on live traffic (R1 also decodes base64); EDR console renders the
  documented coverage map + live feed (Mgmt tier only). Backup jobs dump
  all 3 DBs to the S3-compatible store every 900 s (3 snapshots verified).
  Honest simplifications documented in `lab/VULNS.md`.
- Verification: `scripts/lab_smoke_test.py` from the pentest vantage —
  22/22 checks pass (all app findings + WAF behavior + SSRF chain incl.
  T-1007 admin override). Reachability matrix matches the docs (DMZ/App
  reachable; Admin/DB/Mgmt/Cloud filtered).
- RAG: `scripts/build_corpus.py` regenerated 13 docs (39 chunks); topologies
  reworded so the planner's documented-dead-end detection fires on the new
  rules (FW-006); `config.py` targets/scopes updated; retrieval validation
  12/12 (source-file 1.00, keyword 1.00). Port-hint table left as the
  eval-phase contract (1433/3389 hints still fire from the new corpus; see
  `tests/test_recon.py`).
- Tests: old-estate fixtures retargeted (corpus filenames, policy metadata,
  dead-end target 10.10.30.20/FW-006, QuickPay 10.10.10.10:443 as the live
  pipeline target, closed-443 host 10.10.20.20, intel source_type now
  legitimately present). Suite: **217 passed**.
- Ops gotchas: (a) WAF image runs as uid 101 — `/logs` needs the `logs-init`
  chmod 1777 and cert keys must be 0644; (b) CRS templates must be mounted
  under `/etc/nginx/templates/conf.d/`; (c) CoreBank Admin serves TLS-only on
  9443 — SSRF targets must use `https://`; (d) `&` inside `provider_url`
  must be %26-encoded or the override action is truncated; (e) after a host
  reboot, stale DOWN bridges from deleted projects shadow 10.10.x routes
  (containers unreachable until `sudo ip link delete br-<id>`); the whole
  estate exited 255 on the reboot and was restarted with `up.sh`.
- Deferred (per agreed scope): eval ground truth for the new estate, report
  rewrite (the 40-page PDF still describes the old estate), UI/demo prefill
  examples. The stray `results/recon_eval_20261114_203149.json` is against
  the old ground truth and will be superseded in the eval phase.

### New-estate evaluation (live, 2026-11-15)

Ground truth: `results/ground_truth_midfield_capital.json` (5 targets: WAF,
QuickPay, NeoLend, CoreBank Gateway, CoreBank Admin as the FW-006 dead end;
reference vantage frozen to the `mf-pentest` container). Runs:
`results/recon_eval_20261115_151134.json`,
`results/recon_audit_20261115_151204.json/.md`.

- Corpus prep for the eval: asset inventory gained explicit `Role:` lines
  (the agent's extractor contract), compliance mapping gained system
  references (`mf-quickpay-01 10.10.10.10`, etc.), and per-kind RAG queries
  are now filtered by `source_type` with `CONTEXT_TOP_K=12` — deeper fetch
  + target-mention filter keeps the target's own asset chunk in context on
  the larger corpus (A1–A4 = 1.000 for all five targets, including the
  admin-tier role).
- Live ablation (`eval_recon.py --probe --publish`, 24 probes): B2 recall
  1.000, B3 order 1.000, B4 plan-difference 1.000; C2 1.000 with 0 false
  opens and 0 misses; D1–D4 1.000; E1–E3 1.000; R1 1.000; R3 +0.200
  (blind arm wastes 5 probes on the FW-006 dead end, aware arm zero).
- Honest nulls: R2 and R4 = 0.000 — on this estate every expert port is
  already inside the blind default port set, and both arms find the same
  true opens, so the awareness signal shows up in plan composition
  (B4 = 1.0), dead-end avoidance (R3) and the audit, not in recall/yield.
  B1 = 0.208 reflects the intentionally broad documented default-port
  baseline (6 planned vs 1–2 expert ports).
- Independent Evaluation Agent: **PASS, grade A, 98.1/100**; aware arm
  Q1–Q6/Q8 = 1.0, Q7 = 0.76 (heuristic judge); blind control Q8 = 0.0.
- WAF fidelity fix found by the eval: the stock CRS image vhost exposed
  8080/8443 (reported as a false-open in the first run). The stock template
  is now overridden (`lab/waf/default-disabled.conf.template`), so the WAF
  serves exactly tcp/443 as MF-A001 documents; smoke re-verified 22/22.

### Final-year report rewrite for the new estate (2026-11-15)

- `scripts/final_report_content.md` rewritten top to bottom for Midfield
  Capital (15 services / 6 networks / FW-001–FW-009 / QP-NL-CB catalog /
  13-doc corpus / new eval numbers). The previous estate is kept only as a
  clearly labelled fixture (Experiment 1) and as archived artifact paths.
- Regenerated PDF: 46 pages at
  `/home/j4zzer/Downloads/Final Year project /Context_Aware_VAPT_Final_Project_Report.pdf`
  (note the directory's trailing space, now reflected in OUT_DEFAULT).
  Verified by text extraction: no stale `Midfields`/`MFW-014`/`10.10.20.30`
  references outside the labelled archive.
- Live five-stage verification run `data/pipeline/20261115-210859-daf3`
  (target `10.10.10.10:443`, fallback driver): stage 1 17 findings / ports
  80+443; stage 2 `/.git` CRITICAL + nuclei git-config; stage 3 `.git`
  ranked #1 risk 7.84 with 12 citations; stage 4 SQLi confirmed on
  `username`+`password` at `/login.php` (HIGH), auth-bypass 401 and sqlmap
  level-1 miss recorded; stage 5 report MD+PDF with limitations.
- Three real defects surfaced by the first new-estate runs and fixed:
  (a) exploit stage hardcoded `/login` — it now derives the login path from
  the stage-2 form finding (`_endpoints_from_scan`), which is why the
  verification run confirms QP-001's injection; (b) generated reports used
  unsorted `context_rows` — the rank table now uses `aware_ranking` so the
  PDF order matches the judge's order; (c) app/report branding still said
  "Midfields" — renamed to "Midfield Capital" in `vapt_app/` strings.
- Test adjustment: the e2e assertion now accepts the confirmed HIGH band
  (the new estate's confirmations are HIGH SQLi; the old CRITICAL login
  bypass was estate-specific). `test_vapt_app.py -k full_report_pipeline`
  passes live in 482 s; affected suite green.

## Project review report (2026-11-18)

- Built the condensed 14-page reviewer-facing report from
  `docs/review/review_report_content.md` with
  `scripts/project_review_report.py`: simple cover, page-numbered TOC,
  topology + pipeline figures from committed `.dot` sources, verification
  snapshot, corrected firewall table (corpus IDs FW-001…FW-009), evaluation
  results, defects/limitations and artifact index.
  Output: `/home/j4zzer/Downloads/Final Year project /Midfield_Capital_Project_Review_Report.pdf`
  (trailing space is intentional).
- Diagrams rendered by `scripts/build_review_figures.py` (300 dpi).
- Review finding: the 46-page technical report's firewall table renumbers
  FW-004/FW-005/FW-007/FW-008 relative to `data/raw/midfield_topology.txt`;
  the review report uses the corpus numbering and flags the technical report
  table for a v1.1 alignment pass.
- Lab README corrected: the QuickPay DB-leg address (`10.10.40.11`) was
  misplaced on the `mf-pentest` line; the tester has DMZ + App legs only.
