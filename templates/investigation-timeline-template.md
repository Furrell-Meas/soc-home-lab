# INV-XX — Investigation Timeline

<!-- Generate SIEM rows with:  python scripts/python/timeline.py <alerts.jsonl> --md timeline.md
     then add NON-SIEM rows (attacker tool output, endpoint queries, analyst actions) by hand.
     All times SAST (UTC+2). Say so if a source logs UTC (Sysmon UtcTime, Suricata timestamps may be UTC). -->

| Field | Value |
|---|---|
| Case | INV-XX |
| Timezone | SAST (UTC+2); UTC sources converted: <list> |
| Clock sync checked | SOC-SIEM `timedatectl` ✔ / SOC-WIN `w32tm` ✔ / Kali ✔ |

## Timeline
| # | Time (SAST) | Phase | Host | Actor / source | Event (what happened) | Source type | Evidence ID / ref | Fact or interpretation |
|---|---|---|---|---|---|---|---|---|
| 1 | | Preparation | Kali | analyst | RoE signed, attack window opens | doc | roe.md | FACT |
| 2 | | Initial access attempt | SOC-SIEM | 192.168.56.30 | First failed SSH password for jdoe | Wazuh 5760 | EV-01 L1 | FACT |
| 3 | | Detection | SOC-SIEM | Wazuh | DET-005 fires | Wazuh 100010 | EV-01 L6 | FACT |
| … | | | | | | | | |
| n | | Response | SOC-SIEM | analyst | Account locked | analyst log | EV-06 | FACT (ACTION TAKEN) |

## Key intervals
| Metric | From → To | Value |
|---|---|---|
| Time to compromise | first failure → success | |
| Detection latency | event → alert | |
| Time to contain | first high alert → containment action | |
| Dwell time (lab) | compromise → containment | |
