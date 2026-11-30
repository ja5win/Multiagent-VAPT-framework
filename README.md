# Context-Aware Agentic VAPT

A five-stage vulnerability assessment and penetration-testing pipeline. A model
selects security tools through a validated tool-calling loop; the platform
enforces scope, records evidence, and requires human approval before each stage
can advance. Retrieval is local by default: CPU embeddings, ChromaDB, and any
OpenAI-compatible LLM endpoint.

> Lab and research use only. The pipeline is confirmation-only and does not
> perform exploitation or exfiltrate data. In the disposable lab it uses
> documented seed accounts and benign canaries to validate XSS/IDOR/SSRF.

## Pipeline

| Stage | Purpose | Main tools |
|---|---|---|
| 1 · RECON | Discover live services and context | nmap, masscan, http_probe, DNS/OSINT |
| 2 · SCANNING | Collect vulnerability evidence | nuclei, nikto, sslyze, web_audit, NVD |
| 3 · PRIORITIZE | Rank findings against organizational context | RAG retrieval, graph, EPSS, comparator |
| 4 · VALIDATE | Confirm findings non-destructively | web_path_check, ffuf, sqlmap/msf check, auth/SSRF/XSS/IDOR probes |
| 5 · REPORT | Produce Markdown and PDF evidence report | RAG remediation/compliance, renderer |

Stage 4 is stored internally as `EXPLOIT` for compatibility but is displayed as
`VALIDATE`. It confirms that a finding exists; it never runs an exploit chain,
exfiltrates data, or installs a shell. Lab-profile probes may authenticate with
documented seed accounts and write unique canaries into disposable lab data.
Each stage moves through `pending → running → awaiting_review → approved`.

## Engagement modes

| Mode | Knowledge base | Behavior |
|---|---|---|
| `midfield` | Shared `org_knowledge` | Bundled demo corpus and lab target |
| `company` | Per-session `org_<session_id>` | Upload `.txt/.md/.pdf/.docx`; classification and indexing are session-scoped |
| `evaluation` | None | Context-blind CVSS/EPSS baseline for HTB-style evaluation and writeup comparison |

Company uploads are capped at 80 files, 15 MB each, and 80 MB total. Extracted
excerpts are sent to the configured LLM only after explicit consent. Evaluation
mode never retrieves organizational documents.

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
  Metasploit exploit/payload modules, nmap script-argument abuse.
- Secret-bearing responses are redacted before evidence is stored. Reports
  retain key names, never secret values.
- Missing tools are reported as `skipped`; tool output is never invented.
- Fallback runs are labelled `driver=fallback-deterministic` and are never
  presented as model output.
- HITL approval notes are recorded in the report.

## Verified state

- Lab smoke test: **22/22** checks across all planted findings, the WAF
  pass/block matrix, and the CoreBank SSRF chain.
- Test suite: **295 tests** (292 offline + 3 live-lab).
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
src/tools/         Recon, scanning, and validation tool wrappers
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
- Validation covers a narrow set of web findings; it is not a full exploit
  framework.
- Company collections are isolated per session but have no authentication or
  retrieval-authorization layer. Run on a trusted host.
- The lab is intentionally small and must not be treated as a production
  network.

## License

MIT. See [LICENSE](LICENSE).
