# PB-XX — <Playbook name>

<!-- Copy to playbooks/PB-XX-<slug>.md. Structure follows the NIST incident-handling life cycle
     (Preparation; Detection & Analysis; Containment, Eradication & Recovery; Post-Incident Activity). -->

| Field | Value |
|---|---|
| Playbook ID / version | PB-XX v1.0 |
| Owner | |
| Triggers | Rule IDs / alert names / user report |
| Related detections | DET-… |
| Last tested | YYYY-MM-DD (link evidence) |

## 1. Preparation (must already be true)
- Telemetry required:
- Access required (dashboard, SSH, admin rights):
- Allow-lists maintained (admin hosts, scanners):

## 2. Detection & analysis
### 2.1 Triage questions (answer in the triage record)
1. …
### 2.2 Investigation queries (copy-paste ready)
```text
Wazuh DQL: …
```
```kql
// KQL equivalent
```
### 2.3 Severity mapping
| Condition | Severity |
|---|---|
| e.g. failures only, no success | P3 |
| success after failures | P2 |
| success on privileged account | P1 |

### 2.4 Escalation criteria
Escalate to L2/IR immediately if …

## 3. Containment
| Action | When | Approval required | Automated? | How (exact command / steps) | Rollback |
|---|---|---|---|---|---|
| Time-limited IP block | | none (auto, 180 s) | Wazuh AR | | auto after timeout |
| Lock account | | L2 | No | | `usermod -U` |

## 4. Eradication
## 5. Recovery
## 6. Validation (prove it worked)
- [ ] Re-test …
- [ ] No new alerts for … in … hours

## 7. Communication
| Audience | When | What | Channel |
|---|---|---|---|
| L2 / IR lead | at escalation | case ID, severity, evidence pack | ticket |
| Affected user | after containment | | |
| Privacy officer (personal data involved, POPIA) | immediately if suspected | facts only | phone + ticket |

## 8. Post-incident
- Lessons-learned review within … days
- Detection tuning tickets
- Playbook update (version history below)

## Version history
| Version | Date | Change |
|---|---|---|
