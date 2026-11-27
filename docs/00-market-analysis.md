# South African SOC Job Market Analysis

> **Research date:** 27 November 2026
> **Method:** Manual review of 20 South African job advertisements (Johannesburg, Sandton, Centurion, Cape Town, Gqeberha, Roodepoort) for SOC L1/L2, Junior SOC, Cybersecurity Analyst, Security Operations Analyst, Junior DFIR/Incident Response and SOC Engineer (detection engineering) roles.
> **Purpose:** Build the lab around what employers ask for, not around the number of tools installed.

[← Back to README](../README.md)

---

## 1. Honest limitations of this research

- **Small sample.** 20 adverts is enough to see patterns, not enough for statistics. Counts below are "how many of the 20 adverts mentioned this", not market share.
- **Adverts expire.** Several links point to job boards or aggregators (PNet, Jobsora, Jobiglo, Glassdoor, Expertini). Listings close or move. If a link is dead, search the employer and role title on PNet, CareerJunction or LinkedIn.
- **Recruiter adverts hide the employer.** Many SA adverts come through agencies (Pronel, Sasso, Network IT, Itonga, Boardroom Appointments), so "financial institution" or "MSSP" is often all we know.
- **Banks and telcos post less on open boards.** Absa, Standard Bank, Nedbank, FNB, Capitec, Vodacom and MTN mostly recruit on their own careers portals. I found an FNB SOC/DFIR role and an MTN CTI role, but most bank SOC roles in the sample came through recruiters.
- **"Junior" rarely means zero experience.** Many junior/L1 adverts still ask for 1–2 years of SOC experience or 3–5 years in IT. This lab does **not** replace experience, but it gives you evidence you can show and discuss in its place.

---

## 2. Adverts reviewed

| # | Role | Employer / type | Location | What stood out | Source |
|---|---|---|---|---|---|
| A1 | Level 1 Cyber Security Analyst | Numata Business IT (MSP, 24/7 SOC) | Johannesburg (hybrid) | Network+ and Security+ minimum; OSI networking; Windows workstations; Kill Chain + MITRE ATT&CK; Python/Bash/PowerShell and SIEM (AlienVault, Splunk, RocketCyber) as nice-to-haves; written client updates | [careers-page.com](https://www.careers-page.com/numata-business-it/job/QXX8Y3RY) |
| A2 | SOC Analyst | S-RM (cyber consultancy, MDR) | Cape Town (hybrid) | EDR/SIEM alert triage; Sentinel / SentinelOne; Defender for Endpoint / CrowdStrike; Windows + Linux; Active Directory; M365 monitoring; rule tuning; automation; documentation; 24/7 shifts; SOAR, detection rules, playbooks, MITRE mapping preferred; lists CySA+, SC-200, GCIH, CSA, TryHackMe/CyberDefenders SOC L1 | [greenhouse.io](https://job-boards.greenhouse.io/srm/jobs/4989452101) |
| A3 | Junior SOC Engineer | S-RM (MSSP onboarding) | Cape Town (hybrid) | Log ingestion + detection engineering; SOAR; CI/CD and IaC; Python/Go/PowerShell/Bash; **detection-as-code with version-controlled rules** | [greenhouse.io](https://job-boards.greenhouse.io/srm/jobs/4945655101) |
| A4 | SOC Engineer | S-RM | Cape Town (hybrid) | Detection content in KQL, SPL or SQL; reducing false positives; MITRE ATT&CK coverage mapping | [greenhouse.io](https://job-boards.greenhouse.io/srm/jobs/4872243101) |
| A5 | Tier 1 Security Analyst (SOC) | Netsurit (MSP) | Woodmead, Sandton | Sentinel event queues; M365 security stack (Defender, Entra ID, Purview); writing KQL for investigations and hunting; SIEM, EDR/XDR, TI platforms | [careers-page.com](https://careers-page.com/netsurit/job/Y6R99VX5) |
| A6 | L2 SOC Analyst | Via Pronel Personnel (international org) | Johannesburg | Microsoft stack (Defender, Intune, Azure, Entra ID); Sentinel "Essential"; PowerShell/Python/Regex; threat hunting; automation | [pnet.co.za](https://www.pnet.co.za/jobs--L2-SOC-Analyst-Johannesburg-Pronel-Personnel--4306924-inline.html) |
| A7 | SOC Analyst (Intermediate L2) | Smart4 Energy | Century City, Cape Town | Sentinel, QRadar, Splunk; Defender, CrowdStrike; **Wireshark, tcpdump, Snort**; Palo Alto / Fortigate logs; threat hunting; R450k p.a. | [jobiglo.com](https://za.jobiglo.com/job-soc-analyst-intermediate-l2-cape-town-j-6a0da6c3e549ba7d770bfe13) |
| A8 | SOC Analyst | TLT LLP | Cape Town | Custom KQL; Sentinel, Defender for Endpoint / Cloud; Python, PowerShell, Logic Apps automation; DLP; email/web filtering; CySA+ or CSA | [apply.tlt.com](https://apply.tlt.com/vacancies/5595) |
| A9 | Security Operations Centre Analyst | Sabio Group | South Africa | Detection content in **KQL, Sigma or YARA with version control and test coverage**; "use code, scripts and AI to remove repetitive toil"; SOAR playbooks; Python enrichment pipelines; purple-team work with Red Team and AI Ethics | [sabiogroup.com](https://sabiogroup.com/careers/517408) |
| A10 | L2 SOC / Cybersecurity Analyst | Cape Town MSSP (via IT-Online) | Cape Town | SC-200 / AZ-500 / SC-100 / Security+; Sentinel, KQL, EDR/XDR; tune rules, find detection gaps | [it-online.co.za](https://it-online.co.za/?p=321782) |
| A11 | Cyber Security SOC Engineer | Via Sasso Consulting | Fourways, Johannesburg | SIEM admin (Sentinel, Splunk, QRadar, Elastic); detection rules + correlation; SOAR playbooks; troubleshooting log ingestion; Python/PowerShell/KQL/SPL | [pnet.co.za](https://www.pnet.co.za/jobs--Cyber-Security-SOC-Engineer-Johannesburg-Sasso-Consulting--4287894-inline.html) |
| A12 | Security Analyst (L1/L2) | Via Network IT | Johannesburg North | Hands-on Sentinel; Defender suite; M365 and Azure | [pnet.co.za](https://www.pnet.co.za/jobs--Security-Analyst-Johannesburg-North-Network-IT--4173375-inline.html) |
| A13 | Junior Digital Forensics & IR Analyst | NTT DATA | Gqeberha (hybrid) | EDR, SIEM, **Wireshark, tcpdump**; GCIH listed; R360k–R480k | [jobleads.com](https://www.jobleads.com/za/job/hybrid-junior-digital-forensics-ir-analyst--gqeberha--e7d8808ce7f25b075f63bc39366277cbd) |
| A14 | SOC Analyst (L3, DFIR) | FNB | Randburg | IR + forensics, multi-source timelines, malware triage, reporting; Python/PowerShell; contributes to detection engineering (senior — a target, not an entry role) | [forensicfocus.com](https://www.forensicfocus.com/jobs/south-africa/security-operations-centre-analyst/) |
| A15 | Cyber Security Analyst | Via Stem Recruitment | Cape Town | SIEM (Splunk, LogRhythm, ELK, QRadar, ArcSight, **Wazuh**); KQL; playbooks and automated workflows | [jobleads.com](https://www.jobleads.com/za/job/cyber-security-analyst--cape-town--ea9bf287cbe26fd8543224469d30229e6) |
| A16 | Senior Cyber Security Analyst | Opliciti | Cape Town (hybrid) | Sentinel, **Wazuh**, Splunk, LogRhythm, ELK, QRadar, ArcSight; KQL; automation workflows | [jobleads.com](https://www.jobleads.com/za/job/senior-cyber-security-analyst--cape-town--e59505b0208f8c9f1e0153d0d812fe322) |
| A17 | Senior Cyber Security Analyst | Parvana (recruiter) | Cape Town | AI, ML, automation, SOAR, Sentinel, KQL, threat hunting | [pnet.co.za](https://www.pnet.co.za/results/soc-analyst) |
| A18 | L1/L2 Junior SOC Analyst | BDO | Cape Town | Sentinel use-case and rule development; workbooks and playbooks | [glassdoor.com](https://www.glassdoor.com/Job/south-africa-cyber-security-analyst-jobs-SRCH_IL.0,12_IN211_KO13,35.htm) |
| A19 | SOC Analyst | Via Paracon (expired) | Cape Town | QRadar, McAfee ESM, Azure Sentinel; MITRE ATT&CK; national security clearance | [careerjunction.co.za](https://www.careerjunction.co.za/soc-analyst-job-2621012.aspx) |
| A20 | Analyst – Cyber Threat Intelligence | MTN Group (closed) | Roodepoort (hybrid) | CTI collection/analysis, proactive threat hunting | [remote4africa.com](https://remote4africa.com/jobs/analyst-cyber-threat-intelligence) |

Salary signals in the sample (indicative only): L1 roughly R220k–R335k p.a. (Numata, Boardroom Appointments junior contract), L2 around R450k (Smart4 Energy), junior DFIR R360k–R480k (NTT DATA).

---

## 3. What came up most often (out of 20 adverts)

| Theme | Approx. count | Notes |
|---|---|---|
| Microsoft Sentinel | 13 | By far the most named SIEM. Many adverts treat it as "essential". |
| SIEM alert triage / monitoring (any SIEM) | 19 | Universal. |
| KQL | 9 | Usually paired with Sentinel / Defender. |
| Incident response / containment | 14 | L1 = follow playbook and escalate; L2 = own incidents. |
| Detection rule development / tuning / FP reduction | 8 | Strongest in S-RM, Sabio, MSSP L2 and SOC Engineer adverts. |
| Scripting (Python / PowerShell / Bash / Regex) | 9 | Nice-to-have at L1, expected at L2 and engineer level. |
| SOAR / automation / playbooks | 8 | Logic Apps, SOAR playbooks, "automate repetitive tasks". |
| Microsoft Defender (Endpoint / XDR / Cloud) | 7 | |
| MITRE ATT&CK (and Kill Chain) | 7 | Explicitly asked for in L1 adverts too. |
| Documentation / incident reports / client updates | 8 | Often listed as a core duty, not a soft skill. |
| Splunk | 5 | Second most named SIEM. |
| Windows + Linux OS knowledge, Active Directory | 6 | AD and Entra ID appear alongside Windows. |
| Threat hunting | 8 | Mainly L2. |
| QRadar | 4 | Older/enterprise deployments. |
| Network analysis (Wireshark, tcpdump, Snort/IDS, firewall logs) | 4 | Plus networking fundamentals (OSI, TCP/IP) at L1. |
| Threat intelligence (feeds, IOCs, enrichment) | 6 | |
| Cloud (Azure / M365, some AWS/GCP) | 6 | Mostly Azure + M365 security monitoring. |
| CrowdStrike / SentinelOne | 3 | |
| Wazuh | 2 | Listed beside commercial SIEMs as acceptable experience. |
| Detection-as-code / version-controlled rules (Git, CI/CD) | 3 | S-RM Junior SOC Engineer, S-RM SOC Engineer, Sabio. |
| AI / ML / "use AI to remove toil" | 3 | Sabio, Parvana, and Netsurit's AI-focused employer branding. Small but new. |
| 24/7 shift work | 4 | Be ready to discuss this honestly in interviews. |
| Certifications named | — | Security+ / Network+ (L1), SC-200 (most-named Microsoft cert), CySA+, CSA, GCIH; S-RM also accepts TryHackMe / CyberDefenders SOC paths. |

---

## 4. Essential vs stand-out skills (for an entry-level candidate)

### Essential for L1 (you will be screened on these)
1. SIEM alert triage: read an alert, decide true/false positive, escalate with evidence.
2. Windows security logs (4624, 4625, 4688, 4720, 4740, 1102) and Sysmon basics.
3. Linux authentication logs (`/var/log/auth.log`, sshd, sudo).
4. Networking fundamentals: TCP/IP, ports, DNS, HTTP, SMB, reading a packet capture.
5. MITRE ATT&CK: mapping what you see to tactics and techniques.
6. Following and documenting a playbook; writing clear incident notes and reports.
7. Query language basics (any SIEM), and awareness of KQL because of how much SA uses Sentinel.

### Stand-out skills for a junior candidate
1. **Detection engineering with evidence**: writing, testing and tuning your own rules, and logging false-positive analysis.
2. **Detection-as-code**: rules in Git, documented and tested. (S-RM and Sabio ask for exactly this.)
3. **Scripting for automation**: Python/PowerShell to extract, enrich and summarise evidence.
4. **Network-to-endpoint correlation**: linking IDS alerts to host events.
5. **KQL fluency**, even without a Sentinel tenant.
6. **AI-assisted analysis done safely**: evaluation, prompt-injection testing, human review. Few junior candidates can show this.

---

## 5. Skills matrix

| Skill | Industry Relevance | How My Lab Will Demonstrate It | Priority |
|---|---|---|---|
| SIEM alert triage & monitoring | Universal (19/20) | Wazuh dashboard triage of every scenario; alert triage template filled per alert (Weeks 2–6) | **Essential** |
| SIEM administration & log ingestion | SOC Engineer / L2; "troubleshoot log ingestion" (A11) | Build Wazuh from scratch, enrol agents, prove ingestion, tune heap, fix ingestion faults (Week 1) | **Essential** |
| Microsoft Sentinel / KQL | Most-named SIEM (13/20), KQL 9/20 | **Honest substitute:** KQL practice on the free Azure Data Explorer cluster using my own exported lab telemetry; KQL versions of my detections; free SC-200 learning path. Not claimed as Sentinel experience. (Weeks 2, 3, 4, 8) | **Essential (concepts)** |
| Windows event log analysis | High (L1 core) | 4625/4624/4740/4688/4698/1102 investigations (Weeks 2–4) | **Essential** |
| Sysmon / endpoint telemetry | High (EDR concepts) | Sysmon process, network, file, registry events; parent-child analysis (Weeks 1, 4) | **Essential** |
| EDR/XDR concepts (Defender, CrowdStrike) | 7/20 + 3/20 | Wazuh agent + Sysmon as an open-source EDR-like stack; mapping to Defender Advanced Hunting tables in KQL notes. Not claimed as Defender experience. | **High (concepts)** |
| Linux log analysis | High | SSH brute force on Ubuntu; auth.log, journalctl (Weeks 2–3) | **Essential** |
| Authentication attack investigation | High (brute force, credential attacks) | Full INV-01 incident report (Week 3) | **Essential** |
| Detection engineering (rules, correlation, tuning) | 8/20 | ≥8 custom Wazuh rules with test cases, false-positive notes and ATT&CK mapping (Weeks 2–6) | **High / stand-out** |
| Detection-as-code (Git, Sigma) | 3/20, engineer roles | Rules version-controlled; Sigma versions converted to KQL/SPL with `sigma-cli` (Weeks 2, 4, 8) | **Stand-out** |
| MITRE ATT&CK mapping | 7/20 | Every rule and report mapped; coverage table in README | **Essential** |
| Network analysis (Wireshark, tcpdump, IDS) | 4/20 + networking at L1 | Suricata on Ubuntu feeding Wazuh; PCAP analysis; network-to-endpoint correlation (Week 5) | **High** |
| Incident response & playbooks | 14/20 | NIST-style playbooks; Wazuh Active Response containment with verification (Week 6) | **Essential** |
| Phishing analysis (SPF/DKIM/DMARC) | Common L1 task; MS Defender phishing triage | `.eml` header analysis with my own Python triage script (Week 6) | **High** |
| Threat intelligence / IOCs | 6/20 | IOC extraction, Wazuh CDB list matching, manual enrichment (Week 6) | **Medium–High** |
| Scripting (Python, PowerShell, Bash) | 9/20 | Evidence export scripts, phishing triage script, AI SOC assistant (Weeks 3–7) | **High** |
| SOAR / automation | 8/20 | Wazuh Active Response + Python enrichment pipeline; documented human approval gates (Weeks 6–7) | **Medium–High** |
| Vulnerability management | Mentioned in L1–L2 adverts | Wazuh vulnerability detection + SCA results triaged and prioritised (Week 2, short exercise) | **Medium** |
| Cloud security fundamentals (Azure/M365) | 6/20 | Not hands-on (would need a paid tenant or trial). Free Microsoft Learn SC-200 / Entra modules; KQL on sign-in-style data in ADX. Clearly labelled as conceptual. | **Medium (concepts)** |
| AI-assisted SOC analysis | 3/20 now, rising; SANS 2026: 79% of SOCs use AI | Local-LLM assistant with evidence citations, validator, human review (Week 7) | **Stand-out** |
| AI evaluation & prompt-injection testing | Rare in juniors; OWASP LLM01 | Labelled dataset, metrics, injection tests in log fields (Week 8) | **Stand-out** |
| Report writing & communication | 8/20 explicitly | 4 professional incident reports with evidence index (Weeks 3–6) | **Essential** |

---

## 6. How this changed the lab design

1. **KQL gets a dedicated thread** because of how often SA adverts ask for Sentinel. The honest free route is the free Azure Data Explorer cluster plus my own lab data, never described as "Sentinel experience".
2. **Detection engineering is the technical spine** (Weeks 2–6), with Git versioning and Sigma, because the stand-out adverts ask for it.
3. **Every scenario ends in a written report**, because documentation appears as a core duty.
4. **Network analysis stays, but light.** Suricata and Wireshark cover what the adverts ask for without heavy NSM stacks such as Security Onion, which would not fit in 16 GB.
5. **AI is a differentiator, not the foundation.** It arrives in Week 7, after the manual skills exist to judge its output.
6. **No tools that only pad the README.** Splunk, Elastic, MISP, TheHive and Security Onion are left out of the core build (see [Technology Selection](02-technology-stack.md)).
