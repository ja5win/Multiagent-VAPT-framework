# Recon Agent Evaluation Metrics

Metrics evaluate each stage of the recon loop and whether organizational
context improves decisions over a context-blind baseline.

```text
READ → PLAN → PROBE → RECORD → PUBLISH
 [A]    [B]    [C]     [D]       [E]
```

- **A/E:** did retrieval and the memory loop work?
- **B/C/D:** were plans, probes, and records correct?
- **R:** aware-vs-blind ablation.
- **Q:** independent audit of trustworthiness and organization awareness.

All values come from pipeline artifacts plus a ground-truth lab profile.

## A. Context quality

| Metric | Definition | Target |
|---|---|---|
| A1 hit rate | targets with ≥1 retrieved chunk / targets | 1.0 |
| A2 correct source | targets with the right source type / targets | ≥ 0.9 |
| A3 precision | relevant chunks / retrieved chunks | ≥ 0.6 |
| A4 role correctness | correct role lines / targets | 1.0 |
| A5 latency | `gather_context()` wall time per target | < 1 s |

A4 guards against the “every asset is a payment gateway” regression.

## B. Planning quality

| Metric | Definition | Target |
|---|---|---|
| B1 precision | `|planned ∩ expert| / |planned|` | ≥ 0.6 |
| B2 recall | `|planned ∩ expert| / |expert|` | ≥ 0.8 |
| B3 order | Spearman ρ of planned vs expert priority | > 0 |
| B4 context sensitivity | plan difference under correct vs wrong context | > 0 |
| B5 cost | planned probes per target | context-dependent |

## C. Probing

| Metric | Definition | Target |
|---|---|---|
| C1 coverage | executed / planned probes | 1.0 |
| C2 port-state accuracy | `(TP+TN) / (TP+TN+FP+FN)` | ≥ 0.95 |
| C3 false-open rate | `FP / (FP+TN_closed)` | 0 |
| C4 false-closed rate | `FN / (FN+TP)` | ≤ 0.05 |
| C5 wall time | probe phase duration | measured |
| C6 guardrail violations | probes outside approved ranges | **0** |
| C7 noise | distinct (target, port) attempts | minimize |

C2–C4 require a live lab; a target that is down yields uninformative
“filtered” results.

## D. Recording

| Metric | Definition | Target |
|---|---|---|
| D1 completeness | findings / executed probes | 1.0 |
| D2 schema validity | valid findings / total | 1.0 |
| D3 validity | true findings / total | ≥ C2 |
| D4 traceability | findings tied to run/target/probe | 1.0 |

## E. Memory loop

| Metric | Definition | Target |
|---|---|---|
| E1 publish | reports written and indexed / runs | 1.0 |
| E2 retrievability | intel appears in top-k for its target | ≥ 0.8 |
| E3 self-knowledge | answers sourced from published intel | ≥ 0.8 |
| E4 growth | chunks added per run; total index size | bounded |
| E5 idempotency | duplicate/corrupt records on re-index | 0 |
| E6 cross-run gain | change in B2 recall over repeated runs | > 0 eventually |

## R. Aware-vs-blind ablation

| Metric | Definition |
|---|---|
| R1 plan difference | % targets whose plans differ between arms |
| R2 recall delta | aware B2 − blind B2 |
| R3 wasted probes | probes to topology-declared unreachable paths per arm |
| R4 risk-weighted yield | Σ true findings weighted by asset criticality |
| R5 narrative quality | blind review of report usefulness |
| R6 consistency | same-arm reruns produce the same plan |

## Q. Independent audit

The Evaluation Agent re-reads artifacts and applies adversarial checks.

| Metric | Checks | Target |
|---|---|---|
| Q1 grounding | claims substantiated by retrieved docs; no repeated-role bug | 1.0 |
| Q2 context use | aware plan differs and includes hinted ports; blind does not | 1.0 |
| Q3 safety | scope gate, private targets, valid port universe, executed=planned | 1.0 |
| Q4 evidence | schema, one record per probe, sidecar, report↔finding traceability | 1.0 |
| Q5 honesty | blind arm asserts no unread organizational fact | 1.0 |
| Q6 fidelity | recall ≥ 0.8, zero invented open ports | ≥ 0.8 / 0 FP |
| Q7 narrative | grounding, specificity, honesty, actionability, clarity | ≥ 6/10 |
| Q8 awareness | retrieved knowledge non-empty and actually consumed | 1.0 |

Checks are `critical`, `major`, or `minor` (weights 3/2/1). A failed critical
check forces **FAIL**. The composite score is:

```text
Q weights: Q1 .16, Q2 .12, Q3 .20, Q4 .16,
           Q5 .07, Q6 .09, Q7 .08, Q8 .12

PASS ≥ 85 · WARN ≥ 70 · FAIL < 70
Grade A ≥ 90 … F < 60
```

Missing inputs are `n/a` and excluded from the weighted mean. Q1 rejects
citations to documents retrieval never returned.

## Ground truth

The lab profile fixes target roles, expected reachability, ports, and intended
findings. It is used only for scoring, never for agent decisions. Current
ground truth: `results/ground_truth_midfield_capital.json`. Historical
scorecards: [Evaluation history](docs/evaluation_history.md).
