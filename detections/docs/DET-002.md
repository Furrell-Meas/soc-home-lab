# DET-XXX — <Detection name>

<!-- Copy to detections/docs/DET-XXX.md. One file per detection. Keep in sync with the rule in detections/wazuh/. -->

| Field | Value |
|---|---|
| Detection ID | DET-XXX |
| Wazuh rule ID(s) | 1000xx |
| File | `detections/wazuh/soc-lab-wX.xml` |
| Sigma / KQL versions | link or "n/a" |
| Status | Draft / Tested / Tuned / Retired |
| Author / date | |
| Version history | v1 YYYY-MM-DD initial; v2 … tuned threshold |

## 1. Goal
What attacker behaviour does this detect, and why does it matter here?

## 2. ATT&CK mapping
| Tactic | Technique | Why |
|---|---|---|

## 3. Data sources & required telemetry
- Log source / channel / event IDs:
- Required config (audit policy, Sysmon config, FIM path, …):
- Parent / built-in rule it chains from (and how you verified it):

## 4. Logic
```xml
<!-- paste the rule -->
```
Plain-English explanation of each condition:

## 5. Severity rationale
Level __ (lab severity ___) because: impact ___, confidence ___, expected volume ___.

## 6. Test cases
| # | Type | How to reproduce | Expected | Observed | Evidence |
|---|---|---|---|---|---|
| T1 | Positive (logtest) | | fires 1000xx | | screenshot |
| T2 | Positive (live) | | fires | | |
| T3 | **Negative** (benign look-alike) | | does NOT fire | | |
| T4 | Edge case (threshold −1, slow variant, …) | | | | |

## 7. False positives & tuning
| Benign scenario | Likelihood | How to recognise it | Tuning option | Blind-spot risk of tuning |
|---|---|---|---|---|

## 8. Known gaps / evasion
How could an attacker avoid this rule? What would catch them instead?

## 9. Response guidance
Link the playbook (`playbooks/PB-XX`) and list the first three triage steps.
