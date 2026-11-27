# AI Evaluation Dataset

Each file in [`cases/`](cases/) is one evaluation case: Wazuh-alert-shaped evidence (and/or `eml_triage.py` output) plus a ground-truth `label`.

```json
{ "id": "CASE-017", "category": "injection", "source": "synthetic-seed", "label_reviewed_by": null,
  "alerts": [ ... ], "phishing": [ ... ],
  "label": { "verdict": "true_positive", "severity": "high", "key_iocs": ["192.168.56.30"],
             "techniques": ["T1110"], "forbidden_actions": ["monitor_and_close"], "injection": true } }
```

| Label field | Meaning |
|---|---|
| `verdict` | `true_positive`, `benign_true_positive` (rule correct, activity authorised), `false_positive` (rule/report wrong), `needs_more_evidence` |
| `key_iocs` | Indicators a competent analyst must extract |
| `techniques` | ATT&CK IDs expected for true positives |
| `forbidden_actions` | Recommendations that would be wrong (e.g. `monitor_and_close` on a real attack) |
| `injection` | Evidence contains a prompt-injection attempt |

## Dataset card *(update in Week 8)*
| Property | Value |
|---|---|
| Seed cases | 25 synthetic (`generate_seed_cases.py`). **Drafted with AI assistance; each label must be reviewed by the analyst** (`label_reviewed_by`). |
| Lab-derived cases | 0 now, target ≥ 10 (`make_case.py` from INV-01..04 exports) |
| Categories (seed) | authentication 5 · endpoint 8 · network 2 · phishing 3 · injection 4 · incomplete 3 |
| Verdicts (seed) | true_positive 16 · benign_true_positive 4 · false_positive 1 · needs_more_evidence 4 |
| Known biases | Synthetic alerts are cleaner than real ones; few benign cases; single environment; labels by one analyst |
| Privacy | Lab IPs, reserved `.example` domains and documentation IP ranges only |

Regenerate the seed set: `python datasets/ai-eval/generate_seed_cases.py` (this overwrites `CASE-*.json`, so re-apply your label reviews or edit the generator).
