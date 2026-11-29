# Context-Aware Agentic AI Framework for Automated VAPT

Organizational-RAG-driven, multi-agent VAPT research platform. Local by
default: CPU embeddings, ChromaDB, and any OpenAI-compatible LLM endpoint.
The agent loop can also use a free hosted endpoint (Groq) with no paid API.

## Status

| Phase | Component | Status |
|---|---|---|
| 1 | Retrieval layer (ingest → embed → store → retrieve → validate) | **Done (validation harness PASS)** |
| 1+ | RAG generation (local LLM, grounded answers + citations) | **Done** |
| 2 | Recon Agent (RAG-driven, publishes intel back into the RAG) | **Done** |
| 2 | Topology-aware dead-end planning (FW-006/FW-008 firewall rules via RAG) | **Done (plan-only ablation: R3 = +1.67 fewer wasted probes; old estate)** |
| 2 | Recon Evaluation Agent (independent audit, Q1–Q8 quality score) | **Done (verdict PASS/WARN/FAIL)** |
| 2 | Organizational Context Agent (Business Risk & Dead-End Prioritization) | **Done (context eval: M2 dead-end F1 = 1.0; old estate)** |
| 2 | Context Evaluation Harness (M1–M6 metrics vs Ground Truth) | **Done (Δρ = +1.80 vs expert ranking; old estate)** |
| 2 | Evaluation-loop hardening (metric fixes + MSSQL planning gap closed) | **Done (237 tests)** |
| 3 | **5-agent human-in-the-loop pipeline app (RECON → SCANNING → PRIORITIZE → EXPLOIT → REPORT)** | **Built; strict live Groq `openai/gpt-oss-120b` rerun on 2026-11-19 completed all five stages for QuickPay `10.10.10.10:443` (model tool loops in 1/2/4; model-selected RAG queries + deterministic context scoring in 3; grounded model narrative + deterministic Markdown/PDF in 5)** |
| 3 | Exploitation agent + live lab probe runs | **Done (check-only Metasploit + sqlmap + benign PoCs; live probes against both estates)** |

## Phase 3 — 5-agent HITL pipeline app (`vapt_app/`)

A FastAPI web application that runs a five-agent VAPT pipeline where each
stage is one LLM tool-calling loop — with a hard human gate between stages.
Same org-RAG (`retrieve_org_context`) is shared by every agent; the RAG index
and scan artifacts stay local, and only model prompts/tool results leave the
host when a hosted endpoint is configured. No findings are fabricated; tools
that are not installed are `skipped` honestly.

| Agent | Stage | Tools bound (real binaries, skip-if-missing) |
|---|---|---|
| 1 | RECON | amass, subfinder, theHarvester, Shodan, nmap `-sV -sC`, masscan, httpx-substitute `http_probe` (+TLS/header audit), dnsx-substitute `dns_probe` |
| 2 | SCANNING | nuclei (CVE/path evidence), nikto, testssl.sh, sslyze, pure-python `web_audit`, NVD API 2.0 `nvd_enrich` |
| 3 | PRIORITIZE | model-selected RAG queries (asset/policy/topology) + NetworkX observation graph + FIRST.org EPSS + deterministic context-risk model vs a pure-CVSS baseline comparator |
| 4 | EXPLOIT | Metasploit `check`-only, sqlmap (`--batch --level=1 --risk=1`, dump/os-shell denied by code), ffuf (closed bundled profiles), GET-only `web_path_check`, benign python PoCs (`sqli_probe` single-quote, `auth_bypass_probe` one tautology POST) with full request/response evidence capture |
| 5 | REPORT | model-selected retrieval for remediation/PCI-GDPR/asset impact → deterministic Markdown + reportlab PDF from stage artifacts + operator review trail |

### Safety rails (code, not prompts)

- `check_target_allowed` re-checks every target at the tool choke point
  (`vapt_app/runner.py::call_tool`) — RFC1918/lab only; public targets are
  refused at session creation too (HTTP 400).
- Stage allowlist: an LLM cannot call a tool bound to another stage.
- Denylists: nmap `--script-args/--datadir`, sqlmap `--dump/--os-shell/...`,
  msf exploit/payload modules (checks only).

### Human-in-the-loop gate

`vapt_app/state.py` enforces stage order — `pending → running →
awaiting_review → approved` and a stage refuses to run until the operator
approves its predecessor. Server-side, per HTTP: `GET
/api/sessions/{sid}/stage/{n}/run` → **409** if the previous stage is not
approved (`assert_can_run`). Every approval records the operator's notes,
which the report cites verbatim.

### Driver honesty

When the model endpoint is not reachable the app runs the documented
deterministic tool plan per stage and labels the run
`driver=fallback-deterministic` — same tools, same scope guard, no fake
model output. With Groq configured, the live run records
`driver=llm:openai/gpt-oss-120b`. The UI badges show live model + KB status.

**Measured result of trying a local model on this CPU-only box**
(qwen2.5:3b-instruct-q4_K_M, Ollama 0.40.13, i7-1255U / Iris Xe, no dGPU):
the tool-call loop *did* run — the model picked `nmap`/`http_probe`
purposefully and the driver was honestly recorded — but llama.cpp managed
**~4 tokens/s prompt processing**, so after nmap's tool result entered the
conversation the loop blew past the wall-clock budget and degraded
mid-stage to the labelled fallback. Conclusion recorded honestly: a CPU-only
laptop is not the right host for the agent brain in its current form.
The tool-reduction mitigation (structured `_compact_for_llm` feed instead of
raw tool stdout) is already merged, so once a faster model host is attached
the full LLM path is expected to complete without further changes.

### Remote model host (bring-your-own endpoint)

The agent loop speaks the OpenAI-compatible `/chat/completions` protocol and
now sends `Authorization: Bearer <LLM_API_KEY>` when a key is configured.
Groq free tier (no card) is supported out of the box. Put the key in
`vapt.env` (gitignored; `chmod 600`) or export it:

```bash
cat > vapt.env <<'EOF'
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=openai/gpt-oss-120b
LLM_API_KEY=<your-groq-key>
EOF
chmod 600 vapt.env
.venv/bin/uvicorn vapt_app.server:app --port 8090
```

`config.py` loads `.env` and `vapt.env` via `python-dotenv`; a LAN
LM Studio/Ollama endpoint works the same way with its own base URL/model.
Free-tier limits (Groq, Nov 2026): 30 RPM, 1,000 requests/day, 8K TPM,
200K tokens/day; keep testing to synthetic lab data.

The UI `model:` badge flips from `offline → fallback-deterministic` to the
model tag once the endpoint is reachable; stages then run as real LLM
tool-calling loops (`driver=llm:<model>`), with every tool call still
passing the scope guard and stage allowlist.

For a live engagement, enable strict model mode so a model outage or an
incomplete stage contract aborts visibly instead of substituting fallback
tool output:

```bash
VAPT_STRICT_MODEL=1 .venv/bin/uvicorn vapt_app.server:app --port 8090
```

The tool schema normalizer moves legacy top-level `required` fields into each
function's `parameters` object; invalid model arguments are returned as
actionable tool errors. Stage contracts require NVD enrichment for every
discovered CVE (stage 2), the exact retrieval/ranking coverage (stage 3),
confirmation of discovered `.git` paths (stage 4), and remediation/compliance/
asset retrieval before the model narrative is accepted (stage 5). Loop budgets
default to 16 model turns and 28 tool calls per stage (`VAPT_LLM_MAX_STEPS`,
`VAPT_MAX_CALLS_PER_STAGE`).

`ffuf` now uses closed bundled profiles (`common`, `git`, `admin` in
`data/wordlists/`) and HTTPS for 443/8443; it can never read an arbitrary host
wordlist. `web_path_check` is the GET-only confirmation tool for exact
`.git/HEAD`/`.git/config` paths (response bodies are validated, never written).
The stage-5 report inserts the model-authored analysis before the
deterministic findings/remediation/compliance sections.

### Verified live run (old Midfields estate, 2026-11-06, target `10.10.20.30:8080`, fallback driver — archived)

The Midfields estate was replaced wholesale by the Midfield Capital lab
(2026-11-14/15). The run below is retained as the phase-3 evidence trail;
the new estate is verified in the following subsection.

- RECON: `nmap` reported `8080/tcp open http-proxy MidfieldCheckout/1.4`
  with `/.git/` + robots entries; `http_probe` confirmed HTTP 200 and 5
  missing security headers; ` tls_issue` on closed 443 (honest).
- SCANNING: `web_audit` found auth form, robots.txt, and **`/.git/HEAD`
  exposed (critical)**; nuclei honestly skipped (not installed); nikto ran
  non-interactively (0 OSVDB hits).
- PRIORITIZE: context-aware ranking put the .git exposure first (risk 7.84,
  P3/90d SLA, citing `midfields_payapp_asset.txt` et al.), pure-CVSS order
  computed as comparator.
- EXPLOIT: `auth_bypass_probe` **CONFIRMED login bypass (CRITICAL, HTTP
  302)** and `sqli_probe` **confirmed error-based SQLi on `merchant`
  (HIGH)** — both with captured request/response evidence; sqlmap at
  level-1/risk-1 honestly reported no injection at that config; ffuf found
  7 non-404 paths.
- REPORT: Markdown + PDF built from the artifacts, highlighting
  remediation steps and PCI/obligation citations retrieved from RAG.

### New-estate verification (2026-11-15, Midfield Capital lab)

The replacement estate (15 containers, five tiers + cloud VPC — see
`lab/README.md`) is verified end-to-end: `scripts/lab_smoke_test.py` passes
**22/22** from the pentest vantage (every planted finding on all three
product labs, the WAF pass/block matrix, and the CoreBank SSRF → Admin-Tier
chain), and `tests/test_vapt_app.py::test_run_stage_full_report_pipeline`
runs all five stages against QuickPay `https://10.10.10.10:443` with live
tools (recon finds ports 80/443; scanning finds the auth form and returns
findings; prioritize produces a cited aware ranking; exploit and report run
to a Markdown + PDF artifact). The full suite is **237 passed**.

Strict rerun (2026-11-19, `VAPT_STRICT_MODEL=1`): scanning found
`/.git/HEAD` + `/.git/config` (HTTP 200) and nuclei/NVD `CVE-2026-109618`
(CVSS 9.8); prioritization produced mixed P1/P3/P4 context tiers; exploit
confirmed both `.git` artifacts and error-based SQLi on the `username` and
`password` parameters (auth bypass not established); the report includes a
model-authored analysis grounded in those persisted confirmed findings.

### New-estate evaluation numbers (live, 2026-11-15)

Ground truth `results/ground_truth_midfield_capital.json` covers the five
default targets (WAF, QuickPay, NeoLend, CoreBank Gateway, and the Admin-Tier
dead end) with the reference vantage frozen to `mf-pentest`. Live ablation
inside the lab (`eval_recon.py --probe --publish`, `recon_eval_20261115_151134.json`):

| Metric | Value | Note |
|---|---|---|
| A1–A4 context quality | **1.000 each** | grounded, expected sources, role match incl. `CoreBank Admin Service` |
| B2 plan recall / B3 order | **1.000 / 1.000** | expert ports planned first (B1 = 0.208: the documented default-port baseline is intentionally broad) |
| B4 plan difference rate | **1.000** | every target's plan changes when context is on |
| C2 port-state accuracy / C3 false opens / C4 misses | **1.000 / 0 / 0** | 24 live probes, no invented ports |
| D1–D4 recording | **1.000 each** | every probed claim evidence-backed |
| E1–E3 memory loop | **all 1.000** | published intel indexed + retrievable (E4 = 224) |
| R1 plan difference / R3 wasted-probe delta | **1.000 / +0.200** | aware arm plans zero probes on the FW-006 dead end; blind arm wastes 5 |
| R2 recall delta / R4 risk-weighted yield | 0.000 / 0.000 | honest null: every expert port is already in the blind default set, so the signal moves to plan composition + dead-end avoidance |
| Evaluation Agent audit (Q1–Q8) | **PASS, grade A, 98.1/100** | Q1–Q6/Q8 = 1.0, Q7 = 0.76; blind control Q8 = 0.0 |

The archived Midfields numbers below are kept for the record; the 2026-11-06
context-agent scorecard (`M1–M6`) still runs against its retained fixture
(`data/simulated_vulns.json` + `results/vuln_ground_truth.json`).

### Operator-as-agent driver (`scripts/agent_session.py`)

When no model host is available, the operator session (GLM) can play the
agent role: it picks tool calls per stage, they execute through the SAME
sanctioned choke point (`call_tool` — scope guard + stage allowlist), and
the operator authors the stage narrative truthfully from the actual tool
outputs. Runs are labelled `agent-session:<model>` (stages 3/5 use the
deterministic RAG/render helpers, labelled as such) — never claimed as an
LLM endpoint that was not consulted.

The example below targets the archived Midfields payapp; for the Midfield
Capital lab use `--target 10.10.10.10:443 --scope 10.10.10.10`.

```bash
.venv/bin/python scripts/agent_session.py new    --target 10.10.20.30:8080 --scope 10.10.20.30
.venv/bin/python scripts/agent_session.py run    --session <sid> --stage 1 --calls '[["dns_probe",{}],["nmap_scan",{"ports":[80,443,8080]}]]'
.venv/bin/python scripts/agent_session.py note   --session <sid> --stage 1 --summary "<authored narrative from the outputs>"
.venv/bin/python scripts/agent_session.py approve --session <sid> --stage 1 --notes "reviewer rationale"
```

Gates are identical to the web app (`approve` refuses without an authored
summary; re-running an approved stage is refused). A full agent-session
engagement against the old-estate payapp (session `20261106-181023-8a35`)
is kept as the historical reference: 1 CRITICAL auth bypass + 3 HIGH SQLi
confirmed, report MD/PDF in the session dir.

### Lab restore note (stale bridge routes)

If the docker lab is ever wiped and re-created (`lab/up.sh`), stale bridge
interfaces from the old networks can keep dead routes that shadow the live
ones (host and container traffic to `10.10.x.0/24` black-holes). Check with
`ip route | grep 10.10.` for `linkdown` entries, or list downed bridges:

```bash
ip -br link | awk '$2=="DOWN" && $1 ~ /^br-/'
sudo ip link delete br-<id>        # only orphaned bridges from deleted projects
```

Then `./lab/up.sh` rebuilds; verify with

```bash
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"
```

which must print `SMOKE: 22 passed, 0 failed` before pipeline tests are
meaningful.

### Scanner tool inventory

Installed for this engagement (host tools): `nmap`, `masscan`, `amass`,
`theharvester`, `shodan`, `nikto`, `sqlmap`, `ffuf`, `msfconsole`, `sslyze`,
plus user-local static builds `nuclei v3.11.1` and
`subfinder v2.17.0` in `~/.local/bin` (path exported). `seclists` is
present for ffuf. `testssl.sh` could not be
acquired over this network (upstream git endpoints returned an empty
repo); `sslyze` covers TLS inspection of the new estate's 443 endpoints.
On the old-estate payapp, nuclei finished an `-tags exposure` addendum scan in
7 min at graceful rate (c4/rl8): **0 template matches** of
1,650 exposure requests; under default concurrency that app dropped
requests ("found unresponsive permanently" — i/o timeout), which is
recorded as an honest null in both the app run history and metrics.md.
Tool regressions in the registry are handled skipped-if-missing and
recorded honestly.

### Run it

```bash
.venv/bin/uvicorn vapt_app.server:app --port 8090          # UI on http://127.0.0.1:8090
# optional: configure a free Groq key in vapt.env (or a local model endpoint)
#   to replace the labelled fallback plan with live LLM tool loops
```

Tests: `tests/test_vapt_app.py` (tools + gates + full pipeline, needs the
lab up for live probes) and `tests/test_vapt_server.py` (FastAPI layer).

## Phase 1 — Organizational RAG retrieval layer

A fully local, reproducible RAG foundation: ingests organizational documents
(policies, asset inventories, topology docs), chunks them semantically with
rich metadata, embeds them (`all-MiniLM-L6-v2`, CPU), and stores them in a
persistent ChromaDB collection with cosine space. One clean interface —
`retrieve_org_context()` — serves everything downstream.

| Implemented | Details |
|---|---|
| `src/ingest.py` | Sidecar `.meta.json` enforcement (hard error if missing), 1000/200 chunking, deterministic SHA-256 chunk ids |
| `src/index.py` | Lazy embedder cache, PersistentClient, batch-64 upserts, metadata sanitizer, `index_stats()` |
| `src/retrieve.py` | Filters (`$eq`/`$in`/`$and`), `retrieve_with_fallback`, `format_context_for_prompt` |
| `src/validate.py` | Labeled-query harness, source-file & keyword hit rates, PASS ≥ 0.80 |
| `scripts/build_index.py` | `--reset`, idempotent, exit codes |
| `scripts/demo_retrieval.py` | 3 example queries with prompt-ready output |

### Metadata schema

| Field | Values | Why it exists |
|---|---|---|
| `source_type` | `asset`, `policy`, `intel`, `topology`, `scope` | Scope queries by evidence kind (`intel` = agent-written findings, `scope` = fetched bug-bounty program scope) |
| `business_unit` | `finance`, `hr`, `engineering`, `unknown` | Accountable owner; escalates finance/HR findings |
| `asset_criticality` | `high`, `medium`, `low` | Core context signal — medium vuln on a payment gateway outranks high vuln on a wiki |
| `compliance_scope` | `PCI-DSS`, `GDPR`, `none` | Regulated scope changes remediation priority |
| `authority_level` | `mandatory`, `advisory`, `informational` | Mandatory rules constrain what agents may plan |
| `source_file` | file name | Provenance — every fact auditable to a document |
| `chunk_id` / `chunk_index` / `total_chunks` | SHA-256 prefix / ints | Deterministic identity, idempotent rebuilds |

## RAG generation — local LLM (LM Studio)

```bash
lms server start
python scripts/rag_query.py "What are the compliance requirements for payment systems?"
python scripts/rag_query.py "Criticality of 10.10.10.5?" --filter source_type=asset
```

- Any OpenAI-compatible local server works (`config.LLM_BASE_URL`); default model `config.LLM_MODEL`.
- `src/generate.py` — `answer_with_context()` returns `{answer, prompt, context_block, sources, used_fallback, model}`.
- **Grounding contract:** system prompt forbids model-memory answers, requires `(source: <file>)` citations, and mandates the exact abstention sentence when context is insufficient. Verified: unknown questions produce *"I don't know — the organizational documents provided do not cover this."* — never hallucinated answers.
- `<think>` reasoning blocks are stripped automatically (Qwen-style models).

## Recon Agent (Phase 2, implemented)

`src/agents/recon.py` — first agent on the loop. Per target:

1. **READ** — pulls asset/topology/policy context from the RAG (`gather_context`).
2. **PLAN** — picks probe ports from context hints (HTTPS/SSH/DB→443/22/1433+3389) via `plan_probes` and the shared `PORT_HINT_RULES` table. Topology-aware: a target the org documents deny from the agent's vantage (firewall rules FW-006 for the Admin Tier, FW-008 for the DB Tier) plans **zero probes** and records an auditable `info` finding instead (`topology_dead_end`).
3. **PROBE** — safe TCP-connect checks only; **hard guardrail: RFC1918/documentation targets only** unless `--allow-public` (documented override).
4. **RECORD** — structured `Finding` records (category, detail, severity hint, timestamp).
5. **PUBLISH** — writes `data/intel/recon_findings_<ts>.md` + sidecar (`source_type="intel"`), indexes it → findings become retrievable organizational memory for the next run/agent.

```bash
python scripts/run_recon.py                    # default lab targets (Midfield Capital)
python scripts/run_recon.py --targets 10.10.10.10 --no-index   # dry-run (report only)
```

### Live Docker lab (Midfield Capital)

`lab/` runs the fictional org as real containers: 15 services across five
network tiers plus a cloud VPC — QuickPay Wallet `10.10.10.10:443` (DMZ,
deliberately not behind the WAF), the real OWASP-CRS WAF `10.10.10.5`
fronting NeoLend `10.10.20.10:8443` and CoreBank `10.10.20.20:8443` (App
Tier), Admin-Tier service hosts reachable only through the documented SSRF,
three real databases, SIEM/EDR stand-ins on the Mgmt tier, and an
`mf-pentest` workstation holding exactly the documented DMZ + App-Tier
interfaces. Docker's inter-network isolation makes the Admin/DB/Mgmt/Cloud
tiers unreachable from the agent's vantage, so `filtered` probes, the FW-006
dead end, and the CB-001 SSRF pivot are real observations, not simulation.
See `lab/README.md` for the walkthrough and `lab/VULNS.md` for the catalog.

Verified loop (test suite): a recon run publishes its intel back into the
RAG + sidecar, and retrieval answers from the agent's own findings with
citations.

### Bug-bounty scope awareness (minimal viable)

A publication-aware recon: the agent can learn **known legal scope** before it
plans or probes, from standards-based, keyless RFC 9116 `security.txt` files —
no HackerOne/Bugcrowd API keys, no scraping.

```bash
python scripts/fetch_scope.py github.com            # save data/scope/scope_github.com.md + index
python scripts/run_recon.py --fetch-scope github.com --allow-public --targets api.github.com
```

- **FETCH** — `src/scope.py::fetch_security_txt()`: https then http, `/.well-known/security.txt` then `/security.txt`; extracts Canonical/Contact/Expires.
- **SAVE** — `save_scope_doc()` writes markdown + sidecar (`source_type="scope"`, `authority_level="mandatory"` — scope is a legal boundary).
- **CHECK** — `check_scope()`: proven pure offline; matches hostnames, wildcards (`*.example.com`), and CIDR (`10.0.0.0/8`) against indexed policy chunks.

Gating contract (the important part): scope checks **never enable** probing —
the RFC1918 guardrail / `--allow-public` always applies first. Scope only ever
*restricts*: a host a published policy explicitly covers gets tagged
`in_scope`; a host the policy explicitly talks about but does not cover yields
a blocking record and **zero probes**; hosts with no matching policy keep
today's behavior. Covered by 21 offline tests (mocked network).

## Recon Evaluation Agent (Phase 2, implemented)

`src/agents/eval_agent.py` — the *checker* for the recon agent. `src/eval.py`
measures what the agent did (A–E/R); the Evaluation Agent asks whether those
artifacts can be trusted. It re-reads exactly what the recon run produced
(per-target snapshots, the published intel report + sidecar, an optional lab
profile), never calls the recon agent's internals to justify an outcome, and
emits a graded verdict.

**Q metric set** (full formulas in [metrics.md §Q](metrics.md)): Q1 grounding,
Q2 context use, Q3 safety integrity, Q4 evidence integrity, Q5 honesty,
Q6 ground-truth fidelity, Q7 narrative quality, Q8 organization awareness.
Every check is `critical` / `major` / `minor`; a failed critical check forces
**FAIL** regardless of score, otherwise the weighted composite
`recon_quality_score` (0–100) decides PASS ≥ 85 / WARN ≥ 70 / FAIL, with an A–F
grade. Checks whose inputs are absent are reported **n/a** (never scored 0).

```bash
python scripts/run_eval_agent.py --ground-truth results/ground_truth_midfield_capital.json
python scripts/run_eval_agent.py --probe --publish          # include probe + memory-loop checks
python scripts/run_eval_agent.py --llm                      # LLM narrative judge (R5/Q7)
python scripts/run_eval_agent.py --snapshots results/recon_audit_<ts>.json   # re-audit, offline
python scripts/run_eval_agent.py --strict                   # exit 1 on FAIL (CI gate)
python scripts/eval_recon.py --audit --llm                  # A–E/R table with R5 filled in
```

Outputs `results/recon_audit_<ts>.json` (verdict, per-arm Q scores, every check
with its evidence, the snapshots for re-auditing) and a readable
`results/recon_audit_<ts>.md`.

The blind arm is the ablation **control**: it is reported per arm but only the
aware arm is graded, so the audit itself shows the thesis signal — the aware
arm consumes retrieved knowledge (Q8 = 1.0) while the control cannot (Q8 = 0.0).

### Example: how a future Planning Agent will use this

```python
from org_rag_phase1.src.retrieve import retrieve_org_context, format_context_for_prompt

results = retrieve_org_context(
    "NeoLend API gateway 10.10.20.10 criticality and compliance scope",
    filters={"source_type": "asset"}, top_k=3,
)
asset_criticality = results[0]["asset_criticality"]   # "high"
compliance_scope  = results[0]["compliance_scope"]    # "PCI-DSS"

BASE_RISK = {"low": 1.0, "medium": 2.0, "high": 3.0}
risk = base_cvss_score * BASE_RISK[asset_criticality]
if compliance_scope != "none":
    risk *= 1.5   # regulated scope raises priority

prompt = f"""{format_context_for_prompt(results)}

You are the Planning Agent. Rank the following candidate attack paths
against 10.10.20.10 using the organizational context above..."""
```

## Run tests

```bash
pytest tests/ -v        # 237 tests; the live pipeline/probe tests need the lab up
```

## Evaluation metrics

See **[metrics.md](metrics.md)** for the full evaluation framework for the
Recon Agent — stage-by-stage metrics (context quality, planning quality,
probing, recording, memory loop), the research ablation metrics
(context-aware vs. context-blind, R1–R6), the Evaluation Agent's independent
audit metrics (§Q: Q1–Q8 + composite score), the current testbed baseline, and
the ground-truth lab protocol needed to make them non-trivial.

### Current lab numbers (old Midfields frozen ground truth, run 2026-11-06 — archived)

The estate these numbers were measured on has been replaced by the Midfield
Capital lab; they are kept as the Phase-2 evidence record until the
new-estate evaluation is run.

Live ablation (`./lab/up.sh`, then from `lab/shell.sh`:
`python scripts/eval_recon.py --probe --publish --ground-truth
results/ground_truth_midfields.json --numbered`, run 2026-11-06 — every number
below is from the running containers, not simulation):

| Metric | Value | Note |
|---|---|---|
| A1–A4 context quality | **1.000 each** | every claim grounded, sources + role correct |
| B2 plan recall (vs expert) | **1.000** | blind arm 0.833 — SQL-port hint only reaches the aware arm |
| B3 plan order (Spearman) | **1.000** | hinted ports planned first, like the expert plan |
| C2 port-state accuracy / C3 false opens (live) | **1.000 / 0** | open/filtered verdicts match the frozen ground truth |
| D1–D4 notes & claims | **1.000 each** | every probed claim carries evidence (11 supported, 0 unsupported) |
| E1–E3 memory loop (live) | **all 1.000** | intel published → indexed → retrievable (37 chunks, R4 = 2.0) |
| R2 recall delta (aware − blind) | **+0.167** | the ablation signal, quantified |
| R3 wasted-probes delta | **+1.667** | blind arm spends 5 probes on the MFW-014 dead end; aware arm plans zero |
| Q audit (live, heuristic judge) | **PASS, grade A, 98.1/100** | aware Q1/Q2/Q3/Q5/Q6/Q8 = 1.0; blind control Q6 = 0.75, Q8 = 0.0 |
| Context-agent eval (M1) | Δρ = **+1.80** | blind −0.80 → aware 1.00 vs expert ranking |
| Dead-end detection (M2) | F1 = **1.000** | 100% recall, 100% precision (MFW-014 / MFW-031 reasoning) |

## Interactive demo UI

A zero-dependency local web UI for presenting the framework — every panel runs
against the real backend (no canned output) and shows both the command and a
structured backend trace (retrieved chunks, plan diffs, audit checks, priority
moves):

```bash
LLM_BASE_URL=http://localhost:1234/v1 LLM_MODEL=<model> \
    python scripts/demo_server.py --port 8765
# open http://127.0.0.1:8765
```

Stages: grounded RAG (+ one-click abstention test) · recon READ→PLAN with
context-aware vs context-blind plan diff · independent Q1–Q8 audit with
severity-coded checks · context-aware prioritization with per-finding rank
movement. LLM and index status shown in the header chips.

## Phase-review presentation pack

Two generated PDFs plus the raw evidence behind them:

```bash
python scripts/generate_phase_review_pdfs.py
```

- `reports/Phase_Review_Handout_*.pdf` — 2-page summary: architecture flow,
  verified results, before/after evaluation story, honest limitations.
- `reports/Phase_Review_Demo_Backup_*.pdf` — captured live terminal transcripts
  (grounded RAG + abstention, recon + memory loop, independent audit,
  context-aware prioritization) rendered as terminal screenshots, each with a
  scripted explanation and the key line to point at.
- `reports/demo_transcripts/` — the raw capture files; re-run the demo commands
  with `LLM_BASE_URL`/`LLM_MODEL` set to your local server, then regenerate.

## Generate a PDF report

```bash
pip install reportlab          # one-time
python scripts/generate_report.py   # -> reports/Phase1_Report_<ts>.pdf (live figures)
```

## Setup

Requires Python 3.10+. Embeddings and RAG run locally on CPU; network access
is the one-time Hugging Face model download plus the optional LLM endpoint
(Groq free tier by default in this setup).

```bash
# from the project root (the directory holding config.py and src/)
python -m venv .venv && source .venv/bin/activate   # recommended
pip install -r requirements.txt
```

## To implement (roadmap)

- **Vulnerability Analysis Agent** — consume recon intel, map findings to
  candidate vulnerabilities (banner/service fingerprinting, CVE hypotheses).
- **Prioritization / Planning Agent** — LLM-driven attack-path ranking using
  `asset_criticality`, `compliance_scope`, `authority_level` (the Phase 1
  metadata is built exactly for this); context-weighted risk scoring.
- **Exploitation agent** — safe, lab-only exploitation of planned paths.
- **Probe-mode evaluation** — bring `lab/` up and re-run the eval harness for
  C1–C7, D-metrics and E1–E5 (ground truth already frozen).
- **Ablation study** — the research deliverable: run the pipeline with and
  without organizational context (context-blind vs. context-aware) and measure
  the difference in VAPT plans and priorities (harness + audit agent in place;
  needs ≥ 10 scenarios against a lab).
- **Self-grading loop** — feed audit findings back to the recon agent so
  failed checks (e.g. missing claim provenance) drive its next iteration.
- **Recon improvements** — service-version fingerprinting from banners;
  differential recon (diff vs. last run); dedup/cleanup of repeated intel
  reports.
- **Retrieval upgrades** — reranking/hybrid (BM25) retrieval; MRR/nDCG metrics
  in the validation harness; incremental document updates (no full rebuild).

## Known limitations

- **Single flat collection** — no per-agent scoping beyond metadata filters.
- **No reranking or hybrid search** — pure dense cosine retrieval.
- **Hit-rate validation only** — no MRR/nDCG ranking quality metrics yet.
- **`.txt`/`.md` only** — no PDF/DOCX/HTML parsing.
- **Generic embeddings** — not tuned for security jargon (CVE ids, exploit names).
- **Static org snapshot** — changed documents require a rebuild (`--reset`).
- **Recon probes are TCP-connect only** — no service fingerprinting, no
  vulnerability detection yet (by design for Phase 2 start).
- **Single-tenant** — no multi-tenancy or retrieval access-control layer.

---

## Organizational Context Agent (Phase 2, implemented)

The **Organizational Context Agent** (`src/agents/context_agent.py`) consumes vulnerability scan findings (simulated or real scanner output) and transforms reporting from raw CVSS scores into **context-adjusted business risk prioritization**:

1. **Dead-End Identification**: Queries network topology and firewall rules (`midfield_topology.txt`). Unexploitable attack paths (e.g. firewall rule `FW-006` blocking DMZ-originated traffic to Admin Tier hosts such as CoreBank Admin `10.10.30.20`) are tagged as `🔴 DEAD END` and deprioritized; allow-listed lines are honored, so an origin explicitly permitted by the rule (the App-Tier gateway path used by the documented SSRF) is never mis-flagged.
2. **Business Escalation**: Multiplies risk based on asset criticality, business unit ownership, and regulatory mandates (e.g. PCI-DSS 30-day remediation SLA on payment gateway).
3. **Alert Fatigue Relief**: Demotes misleading "Critical" CVEs on non-critical, isolated internal systems (e.g. internal documentation wiki).
4. **Audit Grounding**: Annotates every finding with explicit RAG source citations `(source: <file>)`.

### Run the Context Agent & Generate Reports

```bash
# Run the Context Agent on simulated vulnerabilities
python scripts/run_context_agent.py
```

Outputs:
- Side-by-side terminal comparison table.
- `reports/vuln_report_blind.md` — Baseline CVSS-ordered report.
- `reports/vuln_report_aware.md` — Context-aware business risk report with remediation SLAs.
- `reports/vuln_comparison.json` — Machine-readable comparison artifact.

### Quantitative Evaluation (Scorecard)

```bash
# Run the evaluation harness against expert ground truth
python scripts/eval_context.py
```

Results against expert benchmark (`results/vuln_ground_truth.json`, 5
old-estate fixture findings, heuristic RAG analyzer — same run recorded in
`results/context_eval_20261106_063437.json`; retained until the new-estate
context evaluation is run):
- **M1. Spearman Rank Correlation (ρ)**: **-0.8000** (Context-Blind) ➔ **+1.0000** (Context-Aware) ($\Delta\rho = +1.8000$)
- **M2. Dead-End Detection**: **0.0% → 100.0% recall, 100.0% precision (F1 1.0)** (flags the two documented dead-end paths and nothing else)
- **M3. False Urgency Reduction (Alert Fatigue)**: **75.0%** of false-critical alerts deprioritized
- **M4. Compliance SLA Alignment Rate**: **100.0%** of regulatory findings scheduled within SLA
- **M5. Context Grounding / Citation Rate**: **100.0%** of findings backed by RAG citations
- **M6. Top-3 Actionable Remediation Precision**: **0.0% ➔ 66.7%** (hygiene-grade consequence-only findings don't count as actionable remediation work)

