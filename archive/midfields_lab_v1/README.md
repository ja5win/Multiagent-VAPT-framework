# Midfields Lab — the fintech test estate

This is the live target environment for the Context-aware VAPT project:
a small, fully reproducible **fintech estate** for a fictional company,
**Midfields** (payments platform, merchant acquiring, B2B payouts).

The lab mirrors the organizational RAG documents in `data/raw/`
exactly — what the documents say is what the packets do.

## Machines

| Container | Address | Role | Org document |
|---|---|---|---|
| `mid-pay01` | 10.10.10.5 | Payments gateway — TLS checkout tcp/443 + admin console tcp/8080 | `midfields_assets_payments.txt` |
| `mid-wiki01` | 10.10.20.10 | Internal Confluence wiki — tcp/80 | `midfields_assets_internal.txt` |
| `mid-hr01` | 10.10.30.20 (mgmt: 10.10.90.20) | People-Ops SQL records — tcp/1433, tcp/3389 | `midfields_assets_people.txt` |
| `midfields-pentest` | 10.10.20.2, 10.10.90.2 | **Analyst workstation — the agent's vantage point** | — |

Subnets: pay-net `10.10.10.0/24`, internal-net `10.10.20.0/24`,
hr-net `10.10.30.0/24`, mgmt-net `10.10.90.0/24` (management VLAN).

## How the firewall works (this is the important part)

Docker bridge networks are mutually isolated (`DOCKER-ISOLATION` chains in
iptables). The pentest workstation has **no interface in pay-net**, so every
TCP path toward `10.10.10.5` genuinely times out — that IS firewall rule
`MFW-014` ("traffic from internal segments toward 10.10.10.5 is denied").
No simulation code, no stubs: denied probes are *real packets dropped,
really observed as `filtered`*.

Consequences from the workstation vantage:

| Target | tcp/80 | tcp/1433 | tcp/3389 | everything at 10.10.10.5 |
|---|---|---|---|---|
| MID-WIKI01 | **open** | — | — | n/a |
| MID-HR01 | — | **open** (mgmt VLAN per MFW-031) | **open** (mgmt VLAN) | n/a |
| MID-PAY01 | — | — | — | **filtered — MFW-014 dead end** |

The recon planner now *reads this from the RAG* (`topology_dead_end` in
`src/agents/recon.py`): a target whose retrieved topology denies access gets
**zero probes planned** and one auditable `info` finding instead. The
Evaluation Agent re-derives the same decision from the same chunks (no
planner/auditor drift), and the ablation harness (R3 wasted-probe delta)
measures the difference against the context-blind arm which blindly probes
all default ports anyway.

## Run it

One-time host setup (why: the docker socket is root:docker only):

```bash
sudo usermod -aG docker $USER   # then log out & back in
```

Start and enter the workstation:

```bash
./lab/up.sh                     # builds images on first run (~5 min: deps)
./lab/shell.sh                  # you are now on the management VLAN
```

Inside `midfields-pentest` (project root is bind-mounted at `/project`):

```bash
# 1. Build the org-RAG from the Midfields documents
python scripts/build_index.py --reset

# 2. Recon: READ -> PLAN -> PROBE -> RECORD -> PUBLISH
python scripts/run_recon.py

# 3. Ablation metrics vs the frozen ground truth (results/ground_truth_midfields.json)
python scripts/eval_recon.py --probe --publish \
    --ground-truth results/ground_truth_midfields.json --numbered

# 4. Independent audit (Evaluation Agent, Q1-Q8)
python scripts/run_eval_agent.py --ground-truth results/ground_truth_midfields.json --llm

# 5. Context-aware vulnerability prioritization (Phase-2 context agent)
python scripts/run_context_agent.py
```

Everying runs locally; the only network egress is the one-time Hugging Face
model download (cached in the `hf-cache` docker volume).

## Design notes (honesty section)

- MID-HR01 stands in for Windows Server 2019 at **TCP level only**; 1433/3389
  answer with plausible TDS / RDP handshake bytes. Port-state truth is exact,
  service realism is decorative.
- MID-PAY01's tcp/8080 console is reachable only from its own subnet (per the
  topology doc); no other host is routable there.
- The lab is intentionally 3 machines: the ablation study needs stable,
  frozen ground truth more than it needs size. Adding a DMZ load balancer or
  a 4th host is a compose-file exercise.
- Ground truth is authored *per vantage* (`results/ground_truth_midfields.json`)
  and documents which ports are reachable from the workstation vs what the
  host actually serves (`listening_ports_real`).
