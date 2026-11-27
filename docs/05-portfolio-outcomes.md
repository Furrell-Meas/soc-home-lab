# Final Portfolio Outcomes

[← Back to README](../README.md)

What you should be able to **show** (artefact) and **do** (competency) after eight weeks, mapped to SA job-advert requirements ([market analysis](00-market-analysis.md)).

## Competencies → evidence
| Competency | You can demonstrate it with | Advert language it answers |
|---|---|---|
| SIEM administration | Wazuh built from scratch; heap tuning; firewalling; agent enrolment; ingestion proof matrix; rule deployment workflow | "SIEM administration", "troubleshoot log ingestion" |
| Security monitoring & triage | ≥ 6 triage records with verdicts and justifications | "monitor and triage alerts", "follow procedures to triage/escalate" |
| Windows log analysis | 4624/4625/4740/4688/4698/4732/1102 analysis in INV-01/02 | "Windows OS", "event log analysis" |
| Linux log analysis | auth.log/journald analysis in INV-01 | "Linux" |
| Endpoint (EDR-style) investigation | Process tree from Sysmon GUIDs; decoded 4104; Autoruns before/after | "EDR/XDR", "endpoint security" |
| Detection engineering | 14+ custom rules with tests, negative tests, FP analysis, ATT&CK mapping, Git history | "develop/tune detection rules", "reduce false positives" |
| Detection-as-code | Rules in Git; Sigma → KQL/SPL conversion | "detection-as-code, version-controlled rules" (S-RM, Sabio) |
| KQL | Hunting and correlation queries on your own telemetry in ADX | "KQL" (9/20 adverts) |
| Network analysis | Suricata + EVE in SIEM; PCAP analysis with Wireshark/tshark; custom signatures; network↔host correlation | "Wireshark, tcpdump, IDS/IPS" |
| Phishing analysis | Header-level analysis; SPF/DKIM/DMARC explanation; triage script | "phishing", "email security" |
| Threat intelligence | IOC table with confidence/expiry; CDB list and signature operationalisation | "threat intelligence", "IOCs" |
| Incident response | 4 reports; 2 playbooks; contained + validated responses; severity matrix | "incident response", "playbooks" |
| Automation / SOAR concepts | Wazuh Active Response with allow-list/timeout; Python evidence tooling | "SOAR", "automate repetitive tasks" |
| Scripting | Python (pipeline, triage, timeline) and PowerShell (simulation, lab control) | "Python/PowerShell" |
| AI-assisted analysis | Local assistant with citations, validator and human review | "use AI to remove toil" (Sabio, Parvana) |
| AI security testing | Labelled dataset, metrics, prompt-injection tests, error analysis | OWASP LLM Top 10 awareness: rare in juniors |
| Professional documentation | Reports with fact/interpretation separation and evidence index | "document incidents", "write reports" |

## Artefact checklist (what a recruiter can click)
- [ ] README with architecture, free stack, results table, and planned/completed status
- [ ] 4 incident reports (INV-01…04) with timelines and evidence indexes
- [ ] Detection catalogue + validation matrix + 14 DET docs
- [ ] 2 Sigma rules, KQL query files, Suricata signatures
- [ ] 2 playbooks + severity matrix
- [ ] AI assistant code, tests, model card, evaluation report with metrics
- [ ] ~47 screenshots, each referenced from a document
- [ ] 5–7 minute demo video

## What this portfolio does *not* prove (say so honestly)
- Production experience: shift work, real alert volumes, real users, business context.
- Hands-on Microsoft Sentinel / Defender / Splunk administration (you practised the concepts and query languages only).
- Active Directory / Entra ID attacks (no domain controller fits the two-VM budget). This is a good next project.
- Malware reverse engineering or memory forensics.

Completing the project doesn't guarantee a job. It gives you specific, verifiable things to discuss, which is what most junior candidates lack.

## Suggested CV bullets (edit to match what you actually completed)
- Built an isolated SOC lab (Wazuh 4.14, Sysmon, Suricata) on a 16 GB laptop using only free software; verified end-to-end ingestion across Windows, Linux and network telemetry.
- Engineered and version-controlled 14 custom detections mapped to MITRE ATT&CK, each with positive and negative tests and false-positive analysis; converted Sigma rules to KQL and SPL.
- Investigated four simulated incidents (credential attack, endpoint persistence, network reconnaissance, phishing) end to end, producing evidence-indexed reports with validated remediation.
- Developed a local-LLM triage assistant with evidence citations, automated hallucination checks and human review; evaluated it against a labelled dataset, including prompt-injection attacks through log fields.
