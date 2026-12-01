# Architecture

The platform combines a local organizational RAG with five human-approved
security stages. The FastAPI app in `vapt_app/` is the only live web pipeline;
`src/agents/recon.py` and `src/agents/context_agent.py` are the standalone
Phase-2 evaluation agents used by the research harness.

## Five-stage pipeline

| Stage | Agent | Bound tools |
|---|---|---|
| 1 | RECON | nmap, masscan, `http_probe` (TLS/header audit), `dns_probe`, amass, subfinder, theHarvester, Shodan |
| 2 | SCANNING | nuclei, nikto, sslyze, pure-python `web_audit`, NVD 2.0 enrichment |
| 3 | PRIORITIZE | RAG asset/policy/topology retrieval, observation graph, EPSS, deterministic context-risk comparator |
| 4 | EXPLOIT | Metasploit `check`/search, sqlmap at level 1/risk 1, ffuf closed profiles, GET-only `web_path_check`, benign probes, consent-gated `proof_exploit` |
| 5 | REPORT | RAG remediation/compliance/asset retrieval, deterministic Markdown + PDF renderer |

Stage 4 is `EXPLOIT`. It is verification-only unless the operator records
explicit proof-only consent for the disposable Midfield lab. Authorized proofs
are fixed by the lab profile: one foreign-record IDOR read, a capped internal
admin response via SSRF, a SQLi admin session, forged-JWT role acceptance
against a nonexistent record, and at most one XSS canary. It never dumps data,
delivers a reverse shell, persists access, approves/overrides a real record, or
runs an arbitrary exploit chain.

### Gate and state machine

`vapt_app/state.py` enforces:

```text
pending → running → awaiting_review → approved
```

A stage refuses to start until its predecessor is approved;
`GET /api/sessions/{sid}/stage/{n}/run` returns `409` when the gate is closed.
Approvals and operator notes are persisted and cited in the report.

## Engagement modes

| Mode | `kb_collection` | Stage 1 gate | Retrieval |
|---|---|---|---|
| `midfield` | `org_knowledge` | preloaded | context-aware |
| `company` | `org_<session_id>` | upload + analysis complete | context-aware, session-scoped |

Company upload (`vapt_app/documents.py`) accepts `.txt`, `.md`, `.pdf`, and
`.docx`; extracts text, classifies metadata with GPT-OSS, writes sidecars, and
indexes into the session collection. Limits: 80 files, 15 MB each, 80 MB total.
The API requires explicit consent before excerpts are sent to the configured
LLM. Legacy sessions with the removed `evaluation` mode remain readable on
disk but are hidden from the session list.

## Ground-truth checks

`vapt_app/ground_truth.py` loads `lab/ground_truth.json`, resolves a session
target/vhost to a documented lab profile, and evaluates a stage run against
required, optional, and forbidden expectations. Matching is deterministic:
types, ports, paths, CVEs, severities, exploit status, and expected priority
classes are normalized before comparison. Consent-gated proof expectations are
skipped without consent and required with it.

`vapt_app/checker.py` persists the result under the evaluated run as
`run["check"]`, together with the ground-truth version and SHA-256, check time,
model, and prompt version. GPT-OSS turns the deterministic result into a
reviewer explanation; model failure degrades only the explanation, never the
verdict. Checks are advisory and never change stage status or approval.
`POST /api/sessions/{sid}/stage/{n}/check` exposes this for Midfield stages
1–4; Report is excluded and unknown targets return `not_available`.

## Safety controls

- `check_target_allowed` runs at session creation and at the tool choke point
  (`vapt_app/runner.py::call_tool`); only RFC1918/lab targets are accepted.
- Each stage has a fixed tool allowlist.
- Denylisted flags: nmap script arguments/datadir, sqlmap dump/OS-shell/file
  options, Metasploit payload/post/encoder modules and `run`/`exploit` commands;
  only auxiliary/exploit `check` and read-only search are accepted.
- `proof_exploit` and `xss_probe` require explicit per-session consent, Midfield
  mode, and a documented profile; arbitrary targets, commands, modules, and
  payloads are rejected.
- Secret-bearing response bodies are redacted before storage; reports retain
  key names only.
- Missing tools are `skipped`; output is never simulated.
- Model-unreachable stages use the documented deterministic plan and are
  labelled `driver=fallback-deterministic`.

## Organizational RAG

Phase 1 is a local, reproducible retrieval layer:

| Component | Responsibility |
|---|---|
| `src/ingest.py` | Enforces `.meta.json`, chunks 1000/200, deterministic SHA-256 chunk IDs |
| `src/index.py` | Lazy CPU embeddings (`all-MiniLM-L6-v2`), ChromaDB collections, batch upserts |
| `src/retrieve.py` | Collection-aware retrieval, filters, prompt formatting |
| `src/validate.py` | Labeled-query hit-rate harness (PASS ≥ 0.80) |
| `scripts/build_index.py` | Idempotent index rebuild; `--reset` supported |

Metadata: `source_type`, `business_unit`, `asset_criticality`,
`compliance_scope`, `authority_level`, `source_file`, `chunk_id/index/total`.
Every downstream claim can be traced to a source document.

## Phase-2 agents

### Recon agent

`src/agents/recon.py` follows READ → PLAN → PROBE → RECORD → PUBLISH. It uses
retrieved asset/topology data to select ports, treats documented firewall
dead ends as auditable `info` findings, probes with safe TCP connects, and
publishes structured intel back into the RAG. A live lab loop is covered by
tests.

### Evaluation agent

`src/agents/eval_agent.py` audits recon artifacts independently. It scores Q1
grounding, Q2 context use, Q3 safety, Q4 evidence integrity, Q5 honesty, Q6
ground-truth fidelity, Q7 narrative quality, and Q8 organization awareness.
Critical-check failures force `FAIL`; otherwise the weighted score uses
PASS ≥ 85, WARN ≥ 70. Missing inputs are `n/a`, never scored zero.

### Context agent

`src/agents/context_agent.py` converts scan findings into business-risk
ranking using asset criticality, ownership, compliance scope, and topology
reachability. Documented dead ends are deprioritized; PCI-DSS and similar
obligations can tighten remediation SLAs. Every adjustment carries a citation.
`vapt_app/priority.py` pins `use_llm=False` for deterministic live ranking.

## Drivers and models

The agent loop speaks OpenAI-compatible `/chat/completions` and sends a bearer
key when configured. `config.py` loads `.env` and `vapt.env`; a LAN LM
Studio/Ollama endpoint works the same way.

```bash
# Optional hosted endpoint
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_MODEL=openai/gpt-oss-120b
LLM_API_KEY=<your-key>
```

Use `VAPT_STRICT_MODEL=1` for live runs so model failures abort instead of
falling back. Loop budgets default to 16 turns and 28 tool calls per stage
(`VAPT_LLM_MAX_STEPS`, `VAPT_MAX_CALLS_PER_STAGE`).

## Lab

`lab/` reproduces Midfield Capital with 15 containers across DMZ, App, Admin,
DB, Management, and Cloud tiers. The pentest workstation has only documented
DMZ and App interfaces, so segmentation and dead ends are real. See
[lab/README.md](../lab/README.md) and [lab/VULNS.md](../lab/VULNS.md).

## Reports

Stage 5 retrieves remediation, compliance, and asset context, then the
deterministic renderer writes Markdown and PDF. The report contains stage
summaries, the context-aware ranking, confirmed/proved exploitation evidence,
compliance mapping, any persisted ground-truth checks (verdict, counts, missing
and forbidden IDs, GT version), the operator review trail, and an honesty
statement. Model-authored narrative is grounded only in persisted evidence and
retrieved text.

Detailed metric definitions live in [metrics.md](../metrics.md); dated evidence
is in [evaluation_history.md](evaluation_history.md).
