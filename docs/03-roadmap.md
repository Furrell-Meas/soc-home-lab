# Eight-Week Roadmap

[← Back to README](../README.md)

**Time assumption:** 10–12 focused hours per week (e.g. 1.5 h on weekdays + 4 h on one weekend day). If you have less, follow the **Minimum path** column. It still produces a credible portfolio.

## Progression at a glance

```mermaid
flowchart TD
    W1["Week 1<br/>Build SIEM + telemetry<br/>verified ingestion"] --> W2["Week 2<br/>Monitoring + detection engineering<br/>first custom rules, KQL basics"]
    W2 --> W3["Week 3<br/>Authentication attacks<br/>INV-01 report"]
    W3 --> W4["Week 4<br/>Endpoint execution + persistence<br/>INV-02 report"]
    W4 --> W5["Week 5<br/>Network monitoring<br/>Suricata + PCAP, INV-03"]
    W5 --> W6["Week 6<br/>Phishing, TI, response<br/>INV-04, playbooks, Active Response"]
    W6 --> W7["Week 7<br/>Local AI SOC assistant<br/>evidence packs, validator, review"]
    W7 --> W8["Week 8<br/>AI evaluation, injection tests,<br/>portfolio + interviews"]
```

## Week-by-week plan

| Week | Theme | VM pairs used | Key skills | Deliverables | Minimum path | Guide |
|---|---|---|---|---|---|---|
| 1 | SOC infrastructure | P3 → P1 → P2 (quick test) | VirtualBox networking, Wazuh install & hardening, agent enrolment, Sysmon, audit policy, ingestion verification, snapshots | Working SIEM with **verified** Windows + Linux + Sysmon events; architecture evidence; snapshots | Skip PowerShell 4104 logging and retention policy | [Week 1](../guides/Week-01-Setup.md) |
| 2 | Monitoring & detection engineering | P1, P3 | Dashboard/DQL, Windows & Sysmon event analysis, Linux logs, Wazuh rule syntax, `wazuh-logtest`, severity, FP analysis, vulnerability/SCA triage, KQL basics, Sigma | 4 custom rules (DET-001..004) with validation evidence; detection docs; 3 alert triage records; KQL notes | 3 rules, skip Sigma conversion | [Week 2](../guides/Week-02-Detection-Engineering.md) |
| 3 | Authentication attacks | P2 (A: SSH) then P1 (B: Windows) | Brute-force simulation, failed→success correlation, lockout analysis, timelines, tuning, KQL version in ADX | **INV-01** full incident report; DET-005..007; timeline; evidence index | Scenario A only | [Week 3](../guides/Week-03-Authentication-Investigation.md) |
| 4 | Endpoint execution & persistence | P1 | Sysmon 1/3/11/13, parent-child trees, encoded PowerShell, scheduled tasks, Run keys, FIM, discovery bursts, endpoint hunting | **INV-02** report; DET-008..011; process tree diagram | 3 techniques instead of 5 | [Week 4](../guides/Week-04-Endpoint-Investigation.md) |
| 5 | Network security monitoring | P2, then P4 | Suricata + ET Open, EVE JSON in Wazuh, Wireshark/tshark, DNS/HTTP/SSH metadata, scan detection, network↔host correlation, one public PCAP exercise | **INV-03** report; custom Suricata rule; DET-012 | Skip public PCAP exercise | [Week 5](../guides/Week-05-Network-Investigation.md) |
| 6 | Phishing, TI & incident response | P4 (phishing), P2 (response) | Header analysis, SPF/DKIM/DMARC, URL defanging, IOCs, CDB lists, severity matrix, playbooks, Active Response containment + verification | **INV-04** phishing report; 2 playbooks; Active Response evidence; IOC list + DET-013 (CDB IOC match) | One playbook | [Week 6](../guides/Week-06-Phishing-and-Response.md) |
| 7 | AI-assisted SOC | P3 (export) → P4 | Ollama, structured output, evidence packs, sanitisation, validator, human review, draft reports | Working `ai-soc` assistant on your INV-01..04 evidence; AI-assisted draft compared with your manual report | Skip NL→query mode | [Week 7](../guides/Week-07-AI-Integration.md) |
| 8 | AI testing & portfolio | P4 (+P1/P2 to re-validate rules) | Labelled dataset, metrics, prompt-injection tests, model comparison, detection regression, README, demo video, mock interview | AI evaluation report; detection validation matrix; final README; video; interview notes | Skip model comparison and video | [Week 8](../guides/Week-08-Testing-and-Portfolio.md) |

## Dependencies you must not skip

| Before... | You must have... |
|---|---|
| Week 2 | Week 1 completion checklist all ✅ (especially *verified* ingestion) |
| Week 3 | At least DET-001 working; the incident report template read |
| Week 5 | Snapshot `W4-complete` of SOC-SIEM (Suricata changes config) |
| Week 7 | At least INV-01 and INV-02 evidence exported to the host with hashes |
| Week 8 | ≥ 10 lab-derived evaluation cases manually labelled (Weeks 3–6), plus the 24 seed cases |

## Snapshot plan (max 3 per VM kept)

| Snapshot | VM | When |
|---|---|---|
| `W1-base-os` | all | After OS updates, before any lab software |
| `W1-wazuh-verified` | SOC-SIEM, SOC-WIN | After the Week 1 completion checklist passes |
| `W4-complete` | SOC-SIEM, SOC-WIN | Before Suricata (Week 5) |
| `W6-complete` | SOC-SIEM | Before AI work; delete `W1-base-os` then |

## Planned vs completed tracking
Update the status column in the README as you finish each item: ⬜ Planned → 🟨 In progress → ✅ Completed (with link to evidence). **Never mark ✅ without linked evidence.**
