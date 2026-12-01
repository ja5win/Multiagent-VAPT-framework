# Context-Aware Agentic VAPT

A five-stage vulnerability assessment and penetration-testing pipeline. A model
selects security tools through a validated tool-calling loop; the platform
enforces scope, records evidence, and requires human approval before each stage
can advance. Retrieval is local by default: CPU embeddings, ChromaDB, and any
OpenAI-compatible LLM endpoint.

> Lab and research use only. Verification is the default. Proof-only
> exploitation is available **only** in the disposable Midfield lab after an
> explicit per-session operator consent; it never dumps bulk data, opens a
> shell, persists access, or performs destructive writes. Proof reads are
> capped and evidence is redacted before storage.

## Pipeline

| Stage | Purpose | Main tools |
|---|---|---|
| 1 · RECON | Discover live services and context | nmap, masscan, http_probe, DNS/OSINT |
| 2 · SCANNING | Collect vulnerability evidence | nuclei, nikto, sslyze, web_audit, NVD |
| 3 · PRIORITIZE | Rank findings against organizational context | RAG retrieval, graph, EPSS, comparator |
| 4 · EXPLOIT | Verify by default; proof-only lab exploitation with explicit consent | web_path_check, ffuf, sqlmap/msf check/search, bounded proof_exploit, XSS canary |
| 5 · REPORT | Produce Markdown and PDF evidence report | RAG remediation/compliance, renderer |

Stage 4 is `EXPLOIT`. Without consent it runs verification only. With explicit
proof-only consent in Midfield mode it may authenticate with documented seed
accounts, read one foreign seeded record, read a capped internal admin response,
prove a SQLi admin session, prove forged-JWT role acceptance against a
nonexistent record, and write one XSS canary. It never dumps data, runs a shell,
persists access, approves/overrides a real record, or performs an exploit chain.
Consent can be revoked until Stage 4 starts and is recorded in the report.
The UI exposes this as a Stage 4 checkbox; the API is
`POST /api/sessions/{sid}/exploit-consent` with
`{"consent": true, "acknowledgement": "proof-only"}`.
Each stage moves through `pending → running → awaiting_review → approved`.

## Ground-truth checks

Stages 1–4 expose a **Check** action in the UI. It compares the latest run with
the authoritative Midfield ground truth in `lab/ground_truth.json` and shows
matched, missing, mismatched, forbidden, optional, and consent-skipped
expectations. The deterministic match is the verdict; GPT-OSS only explains it
for reviewers. Checks are advisory: they never approve a stage or change its
status, and the result is stored with the run it evaluated.

Checks are available only for Midfield sessions whose target and vhost resolve
to a documented lab profile. Stage 5 (Report) is excluded. Proof expectations
are consent-gated: without consent they are reported as skipped, with consent
they become required. The API is
`POST /api/sessions/{sid}/stage/{n}/check`.

## Engagement modes

| Mode | Knowledge base | Behavior |
|---|---|---|
| `midfield` | Shared `org_knowledge` | Bundled demo corpus and lab target |
| `company` | Per-session `org_<session_id>` | Upload `.txt/.md/.pdf/.docx`; classification and indexing are session-scoped |

Company uploads are capped at 80 files, 15 MB each, and 80 MB total. Extracted
excerpts are sent to the configured LLM only after explicit consent.

## Quick start

Requirements: Python 3.12+, Docker/Compose for the lab, and optionally an
OpenAI-compatible model endpoint (Groq is supported).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: configure a hosted model. Never commit this file.
cat > vapt.env <<'EOF'
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=openai/gpt-oss-120b
LLM_API_KEY=<your-key>
EOF
chmod 600 vapt.env

# Build the shared organizational index once (add --reset to rebuild).
python scripts/build_index.py --reset

VAPT_STRICT_MODEL=1 .venv/bin/uvicorn vapt_app.server:app --host 127.0.0.1 --port 8090
```

Open <http://127.0.0.1:8090>. Strict mode makes model outages or incomplete
stage contracts fail visibly instead of silently using fallback output.

For WAF-fronted lab targets, set the session **vhost** field to
`neolend.midfield.lab` or `corebank.midfield.lab`. The probe still connects to
the session target; only the HTTP `Host` header changes.

### Lab and tests

```bash
cd lab && ./up.sh
sg docker -c "docker exec mf-pentest python3 /project/scripts/lab_smoke_test.py"

pytest tests/ -q   # live tests require the lab
pytest -q          # offline subset
```

Expected smoke result: `SMOKE: 22 passed, 0 failed`.

## Safety model

- Targets must be RFC1918/lab addresses; scope is re-checked at the tool choke
  point (`vapt_app/runner.py::call_tool`).
- Stage allowlists prevent a model from calling another stage's tools.
- Dangerous flags are denied in code: sqlmap dump/shell/file options,
  Metasploit payload/post/encoder modules and `run`/`exploit` commands (only
  auxiliary/exploit `check` and read-only search are allowed), and nmap
  script-argument abuse.
- Proof exploitation requires per-session consent, Midfield mode, and a
  documented lab profile; arbitrary URLs, commands, modules, and payloads are
  not accepted.
- Secret-bearing responses are redacted before evidence is stored. Reports
  retain key names, never secret values.
- Missing tools are reported as `skipped`; tool output is never invented.
- Fallback runs are labelled `driver=fallback-deterministic` and are never
  presented as model output.
- HITL approval notes are recorded in the report.

## Verified state

- Lab smoke test: **22/22** checks across all planted findings, the WAF
  pass/block matrix, and the CoreBank SSRF chain.
- Ground-truth checks on real run `20261201-115555-06af` (QuickPay,
  `10.10.10.10:443`): stages 1–4 all **PASS** with every required finding
  matched and no mismatched or forbidden claims; the scan and prioritization
  stages each have one optional expectation not observed, and Stage 4 correctly
  skipped its three consent-gated proof expectations. Each check has a GPT-OSS
  reviewer explanation.
- Ground-truth matcher, Check API, and report rendering: **12 tests** passing.
- Strict five-stage run against QuickPay (`10.10.10.10:443`) completed on
  2026-11-19 with `openai/gpt-oss-120b`.
- Live five-stage verification on 2026-11-30 confirmed QuickPay auth bypass,
  SQLi, stored XSS, IDOR and weak cookies; NeoLend error-based SQLi, upload
  XSS and IDOR through the WAF vhost; and CoreBank SSRF plus `.git` disclosure
  through the WAF, including the base64 CRS 931 bypass.
- The report renderer marks non-confirmed observations separately and never
  promotes an HTTP 200 response to a confirmed finding.

Current evaluation numbers are summarized in [Metrics](metrics.md); dated
evidence is preserved in [Evaluation history](docs/evaluation_history.md).

## Project layout

```text
vapt_app/          FastAPI app, state machine, stage agents, renderer
src/               RAG, recon/context agents, evaluation harness
src/tools/         Recon, scanning, verification and proof-exploitation wrappers
lab/               Midfield Capital Docker lab and vulnerability catalog
data/raw/          Organizational corpus and metadata sidecars
data/pipeline/     Curated pipeline evidence
results/           Ground truth and evaluation artifacts
docs/              Architecture, history, troubleshooting, review material
tests/             Offline and live-lab test suites
```

## Documentation

- [Architecture](docs/architecture.md)
- [Evaluation history](docs/evaluation_history.md)
- [Metrics definitions](metrics.md)
- [Lab walkthrough](lab/README.md) and [vulnerability catalog](lab/VULNS.md)
- [Lab troubleshooting](docs/lab_troubleshooting.md)
- [Review report](docs/review/review_report_content.md)

## Known limitations

- Retrieval is dense-only; no reranking or hybrid search.
- Proof exploitation covers a narrow, fixed set of web findings in the bundled
  lab; it is not a general exploit framework.
- Company collections are isolated per session but have no authentication or
  retrieval-authorization layer. Run on a trusted host.
- The lab is intentionally small and must not be treated as a production
  network.

## License

MIT. See [LICENSE](LICENSE).
