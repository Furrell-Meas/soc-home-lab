# TRI-XXX — Alert Triage Record

<!-- Copy to investigations/triage/TRI-XXX.md (or into an INV folder as triage.md). Target: 10–20 minutes per alert. -->

| Field | Value |
|---|---|
| Triage ID | TRI-XXX |
| Alert time (SAST) | |
| Rule ID / name | |
| Rule level → lab severity | e.g. 10 → High |
| Agent / host | |
| Analyst / triage start–end | |

## 1. What fired and why
- Rule logic in one sentence (read the rule XML: what condition matched?):
- Raw event(s) that matched (paste key fields, not the full JSON):

## 2. Context questions
| Question | Answer | Evidence |
|---|---|---|
| Who? (user, account type, privileged?) | | |
| What? (process / command / action) | | |
| Where? (host, criticality) | | |
| From where? (source IP / internal / allow-listed?) | | |
| When? (business hours? matches a change window?) | | |
| How often? (first time? recurring? volume in last 24 h / 7 d) | | |
| Related alerts (same source, user or host ±1 h) | | |

## 3. Quick checks performed
- [ ] Searched source IP across all logs (`data.srcip:… or data.src_ip:…`)
- [ ] Searched user across all logs
- [ ] Checked host for activity before and after
- [ ] Checked whether the activity matches a known benign pattern / allow-list
- [ ] Checked threat intel / IOC list

## 4. Verdict
| | |
|---|---|
| Verdict | True positive / Benign true positive / False positive / Needs more evidence |
| Confidence | Low / Medium / High |
| Severity (matrix) | P1–P4 |
| Justification (2–4 sentences, citing the evidence above) | |

## 5. Next action
- [ ] Close with justification
- [ ] Escalate to L2 / open INV-XX: reason
- [ ] Tuning suggestion for the rule (link DET doc):
