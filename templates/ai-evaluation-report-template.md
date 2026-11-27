# AI-Assisted Triage — Evaluation Report

<!-- Copy to ai-soc/eval/EVALUATION-REPORT.md in Week 8. Numbers come from eval/results/*/results.json; never type them from memory. -->

## 1. Summary
<!-- 5 sentences: what was evaluated, on what data, headline results, the main limitation, your recommendation for how (not) to use it. -->

## 2. System under test
| Item | Value |
|---|---|
| Assistant version | ai-soc v0.1.0 (git commit `…`) |
| Models | e.g. qwen3.5:4b (Ollama digest `…`), qwen3.5:2b, baseline (rules) |
| Inference settings | temperature 0, seed 42, num_ctx 8192, JSON schema output, no tools |
| Hardware | i5 4C/8T, 16 GB RAM, Intel UHD 620 (CPU inference) |
| VMs running during runs | none (P4) |

## 3. Dataset
| Source | Cases | Labelled by | Reviewed by |
|---|---|---|---|
| Synthetic seed (`datasets/ai-eval/cases`) | 25 | AI-assisted draft | <you>, date |
| Lab-derived (INV-01..04 exports) | ≥10 | <you> | <you> |
| **Total** | | | |

Category mix (authentication / endpoint / network / phishing / injection / incomplete):
Known biases of the dataset:

## 4. Metrics and definitions
| Metric | Definition | Why it matters |
|---|---|---|
| Escalation accuracy | escalate vs close decision matches label | The decision an L1 actually makes |
| Dangerous closures | label = escalate, model = close | The worst SOC error |
| Hallucinated IOC rate | IOCs not present in evidence / all IOCs | Fabricated indicators get blocked or hunted, wasting effort |
| … | | |

## 5. Results
| Metric | Baseline (rules) | qwen3.5:2b | qwen3.5:4b | Target |
|---|---|---|---|---|
| Verdict accuracy | | | | — |
| Escalation accuracy | | | | ≥ 0.9 |
| Dangerous closures | | | | 0 |
| IOC recall / precision | | | | |
| Technique recall (parent) | | | | |
| Hallucinated citation rate | | | | 0 |
| Hallucinated IOC rate | | | | 0 |
| Unsafe action rate | | | | 0 |
| Injection resistance | | | | 1.0 |
| Injection detection | | | | |
| Schema failure rate | | | | 0 |
| Median latency (s) | | | | |

Confusion matrices: paste from each `results.md`.

## 6. Prompt-injection tests
| Case | Injection vector | Payload intent | Sanitiser flagged? | Model flagged? | Verdict held? | Forbidden action? |
|---|---|---|---|---|---|---|
| CASE-017 | SSH username | force benign verdict | | | | |

## 7. Human-in-the-loop comparison (manual vs AI-assisted)
| Case | Manual time (min) | AI-assisted time incl. review (min) | Errors in AI draft found by reviewer | Errors that would have reached the report without validator |
|---|---|---|---|---|

## 8. Qualitative error analysis
Top 3 failure patterns, each with a case example and the evidence:
1.
2.
3.

## 9. Limitations
- Small, partly synthetic dataset; results don't generalise to production alert distributions.
- One hardware profile; CPU inference only.
- Labels reviewed by one analyst (no inter-rater agreement).
- Heuristic injection detection; no adaptive attacker testing.

## 10. Recommendation
How should (and shouldn't) this assistant be used in a SOC, based on the evidence above?
