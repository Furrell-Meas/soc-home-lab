# Detection Engineering Catalogue

All detections are **code**: Wazuh XML in [`wazuh/`](wazuh/), vendor-neutral Sigma in [`sigma/`](sigma/), KQL/SPL in [`kql/`](kql/), Suricata signatures in [`../configs/suricata/local.rules`](../configs/suricata/local.rules), and documentation per rule in [`docs/`](docs/).

Custom Wazuh rule IDs: `100000–100099` (lab range). Deploy one file per week to `/var/ossec/etc/rules/`, then validate with `wazuh-analysisd -t`.

## Catalogue
| DET | Rule ID | Name | ATT&CK | Source | File | Status |
|---|---|---|---|---|---|---|
| DET-001 | 100001 | Wazuh agent disconnected (telemetry loss) | T1562.001 | Wazuh internal | `soc-lab-w2.xml` | ⬜ Planned |
| DET-002 | 100002 | Member added to local Administrators | T1098, T1078.003 | Security 4732 | `soc-lab-w2.xml` (+ Sigma) | ⬜ Planned |
| DET-003 | 100003 | SSH login from non-admin source | T1021.004, T1078 | auth.log | `soc-lab-w2.xml` | ⬜ Planned |
| DET-004 | 100004 | New local Linux user | T1136.001 | auth.log | `soc-lab-w2.xml` | ⬜ Planned |
| DET-005 | 100010 | SSH brute force (5 in 60 s) | T1110.001 | auth.log | `soc-lab-w3.xml` | ⬜ Planned |
| DET-006 | 100011 | SSH success after brute force | T1110.001, T1078 | auth.log | `soc-lab-w3.xml` (+ KQL) | ⬜ Planned |
| DET-007 | 100012/13 | Windows failed-logon burst + lockout | T1110.001 | Security 4625/4740 | `soc-lab-w3.xml` | ⬜ Planned |
| DET-008 | 100020 | PowerShell encoded command | T1059.001, T1027 | Sysmon 1 | `soc-lab-w4.xml` (+ Sigma → KQL/SPL) | ⬜ Planned |
| DET-009 | 100021 | Scheduled task via schtasks /create | T1053.005 | Sysmon 1 | `soc-lab-w4.xml` | ⬜ Planned |
| DET-010 | 100022 | Run / RunOnce key value set | T1547.001 | Sysmon 13 | `soc-lab-w4.xml` | ⬜ Planned |
| DET-011 | 100023 | Executable/script added to C:\Users\Public | T1105, T1036.005 | FIM | `soc-lab-w4.xml` | ⬜ Planned |
| DET-S1 | 100024/25 | Discovery-command burst (stretch) | T1033, T1082, T1087.001 | Sysmon 1 | `soc-lab-w4.xml` | ⬜ Planned |
| DET-012 | 100030 | 10+ IDS alerts from one source in 60 s | T1046 | Suricata EVE | `soc-lab-w5.xml` | ⬜ Planned |
| DET-013 | 100040–42 | IOC match (IP list, phishing domain) | T1566.002 | CDB list, Suricata | `soc-lab-w6.xml` | ⬜ Planned |
| DET-014 | 100014 | Invalid-user SSH burst (Active Response trigger) | T1110 | auth.log | `soc-lab-w6.xml` | ⬜ Planned |

## Detection validation matrix (fill in during Week 8)
| DET | Last test (date) | Method (logtest / live) | Positive test | Negative test | Alerts in 8 weeks | Of which simulations | FP decision | Evidence |
|---|---|---|---|---|---|---|---|---|
| DET-001 | | | | n/a | | | | |
| DET-002 | | | | | | | | |
| DET-003 | | | | admin host must not fire | | | | |
| … | | | | | | | | |

## ATT&CK coverage (planned)
| Tactic | Techniques covered by custom detections |
|---|---|
| Initial Access / Credential Access | T1110.001, T1110, T1566.002 |
| Execution | T1059.001 |
| Persistence | T1053.005, T1547.001, T1136.001, T1098 |
| Defense Evasion | T1027, T1036.005, T1562.001 |
| Discovery | T1033, T1082, T1087.001, T1046 |
| Lateral Movement | T1021.004 |
| Command and Control | T1105 |
