# Project Plan: Context-Aware VAPT

## Goal

Demonstrate that organizational context (asset criticality, ownership,
topology, and compliance obligations) improves vulnerability prioritization
over raw CVSS ranking.

## Baseline problem

Context-blind scanners over-rank high-CVSS issues on isolated or low-impact
assets and under-rank serious issues on regulated, reachable services. They
also waste effort on documented firewall dead ends.

## Approach

1. Build a local RAG from organizational documents with enforced metadata and
   source citations.
2. Implement a recon agent that plans probes from retrieved asset and topology
   facts and publishes findings back into the corpus.
3. Implement a context agent that adjusts risk using criticality, business
   unit, reachability, and compliance scope.
4. Add independent evaluation checks for grounding, safety, evidence integrity,
   honesty, and context use.
5. Expose the work through a human-in-the-loop five-stage pipeline and a
   reproducible Docker lab.

```text
documents → RAG → recon plan → probes → findings
                                      ↓
                         context ranking + evaluation
                                      ↓
                              VAPT report
```

## Evaluation metrics

| Area | Examples |
|---|---|
| Context quality | source hit rate, role correctness, citation grounding |
| Planning | plan recall/order, context sensitivity, dead-end avoidance |
| Probing | port-state accuracy, false opens/closes, scope violations |
| Recording | completeness, schema validity, traceability |
| Memory loop | publish/index success, retrievability, cross-run improvement |
| Research | aware-vs-blind plan difference, recall delta, wasted-probe delta |
| Audit | Q1–Q8 independent checks and weighted score |

Definitions and formulas: [metrics.md](metrics.md). Historical results:
[Evaluation history](docs/evaluation_history.md).

## Milestones

| Phase | Status |
|---|---|
| Local RAG ingest/index/retrieve/validate | Done |
| Recon agent + memory loop | Done |
| Recon/context evaluation harness | Done |
| HITL five-stage pipeline | Done |
| Company upload, context-aware stages, and ground-truth checks | Done |
| Lab, smoke tests, and report generation | Done |

## Near-term work

- Add authenticated web tests and stronger XSS/IDOR confirmation.
- Add hybrid retrieval/reranking and per-business-unit scoping.
- Improve report evidence with screenshots and richer ground-truth summaries.
- Expand lab topology and segmentation coverage.
