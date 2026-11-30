# Evaluation History

Dated evidence is retained for audit and comparison. Current results are in the
root [README](../README.md); metric definitions are in [metrics.md](../metrics.md).

## Archived Midfields estate

The original Midfields containers were replaced by the Midfield Capital lab on
2026-11-14/15. These results were measured on the running old estate.

### Live pipeline run (2026-11-06)

Target `10.10.20.30:8080`, fallback-deterministic driver.

- **RECON:** `nmap` found `8080/tcp`; `http_probe` found HTTP 200, `/.git/`,
  `robots.txt`, and five missing security headers.
- **SCANNING:** `web_audit` found the auth form and critical `/.git/HEAD`
  exposure. nuclei was skipped (not installed); nikto returned no OSVDB hits.
- **PRIORITIZE:** context-aware ranking put `.git` first (risk 7.84, P3/90-day
  SLA) with citations; the pure-CVSS order was retained as comparator.
- **VALIDATE:** auth bypass and error-based SQL injection on `merchant` were
  confirmed with request/response evidence. sqlmap level 1/risk 1 was negative;
  ffuf found seven non-404 paths.
- **REPORT:** Markdown/PDF included remediation and PCI/compliance citations.

### Ablation (2026-11-06)

| Metric | Result |
|---|---|
| A1–A4 context quality | **1.000 each** |
| B2 / B3 plan recall and order | **1.000 / 1.000** |
| C2 port-state accuracy / false opens | **1.000 / 0** |
| D1–D4 recording | **1.000 each** |
| E1–E3 memory loop | **1.000 each** |
| R2 recall delta (aware − blind) | **+0.167** |
| R3 wasted-probe delta | **+1.667** |
| Q audit (heuristic) | **PASS, grade A, 98.1/100** |
| M1 Spearman Δρ | **+1.80** |
| M2 dead-end F1 | **1.000** |

## Archived context-agent scorecard

Measured on the retained old-estate fixture
(`data/simulated_vulns.json` + `results/vuln_ground_truth.json`).

| Metric | Result |
|---|---|
| M1 rank correlation | **−0.8000** blind → **+1.0000** aware |
| M2 dead-end detection | **100% recall / 100% precision** (F1 1.0) |
| M3 false-urgency reduction | **75.0%** |
| M4 compliance SLA alignment | **100.0%** |
| M5 citation rate | **100.0%** |
| M6 top-3 remediation precision | **0.0% → 66.7%** |

## Current evidence

Current Midfield Capital verification lives in the root
[README](../README.md). Raw evaluation artifacts are in `results/`; curated
live-run evidence is in `data/pipeline/`.
