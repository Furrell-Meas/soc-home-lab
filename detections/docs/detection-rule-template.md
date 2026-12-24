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
<!-- One short paragraph. Answer this: if this alert fires at 3am, what does it mean, and why should anyone care? Write it for a manager, not a techie. -->

## 2. ATT&CK mapping
| Tactic | Technique | Why |
|---|---|---|

## 3. Data sources & required telemetry
- Log source / channel / event IDs:
<!-- Where is the log written on the machine? -->

- Required config (audit policy, Sysmon config, FIM path, …):
<!-- What has to be configured for that log to exist at all? -->

- Parent / built-in rule it chains from (and how you verified it):
<!-- Which built-in rule is the parent, and how did you verify it? "I checked" isn't evidence. Which command or screenshot proves it? -->

## 4. Logic
```xml
<!-- paste the rule -->
```
Plain-English explanation of each condition:

## 5. Severity rationale
Level __ (lab severity ___) because: impact ___, confidence ___, expected volume ___.
<!-- Use the scale in Part 8 and think about three things:

Impact: if this were real, what could the attacker do next?
Confidence: how often would this fire for something innocent?
Volume: how many times a day would an analyst see it? -->

## 6. Test cases
| # | Type | How to reproduce | Expected | Observed | Evidence |
|---|---|---|---|---|---|
| T1 | Positive (logtest) | | fires 1000xx | | screenshot |
| T2 | Positive (live) | | fires | | |
| T3 | **Negative** (benign look-alike) | | does NOT fire | | |
| T4 | Edge case (threshold −1, slow variant, …) | | | | |

<!-- T1 (positive): what did you feed logtest, what did you expect, and what actually happened the first time?
T3 (negative): why does this rule need a negative test? What would have happened if you'd skipped it?
T4 (edge case): think of a tricky case. Logging in from the SIEM to itself? From an IP you haven't thought of?
Evidence: which screenshot proves each row? -->

## 7. False positives & tuning
| Benign scenario | Likelihood | How to recognise it | Tuning option | Blind-spot risk of tuning |
|---|---|---|---|---|
<!-- What innocent thing could cause this exact log line?
How would an analyst tell the difference?
If I tuned it out, what could an attacker now hide behind? That's the "blind-spot risk" column, and it's what separates good answers from average ones. -->

## 8. Known gaps / evasion
How could an attacker avoid this rule? What would catch them instead?
<!-- Think like the attacker: how would you get past this rule? Then ask: what other detection would catch you? -->

## 9. Response guidance
Link the playbook (`playbooks/PB-XX`) and list the first three triage steps.
<!-- If you were the L1 analyst on shift, what are the first three things you'd check? -->