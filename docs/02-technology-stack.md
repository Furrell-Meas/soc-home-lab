# Technology Selection & Cost Verification

[← Back to README](../README.md)

> **Rule for this project:** no free trials, promotional credits, paid APIs, expiring licences, paid ingestion or commercial cloud subscriptions. Everything below is free **indefinitely** for this personal, non-commercial lab. Prices and terms were checked in November 2026. Re-check them if you read this much later.

## 1. Licensing that is *not* free software (accounted for separately)

| Item | Status | Notes |
|---|---|---|
| Windows host OS | **Already owned** | Your existing licensed Windows installation. Not counted as "free software". |
| Windows VM | **Already available (you said so)** | A Windows guest needs its own valid licence to be fully activated. Microsoft's Windows evaluation ISOs are *time-limited trials*, so they are **not** part of this lab's free stack. If your VM is unactivated, it still works with cosmetic limits; making sure it is licensed correctly is your responsibility. |
| Internet & electricity | Your own | Downloads total roughly 15–20 GB (ISOs, Wazuh packages, model). |

## 2. Core stack

| Tool | Purpose | Cost | Resource Requirements | Reason for Selection |
|---|---|---|---|---|
| **Oracle VirtualBox 7.x** (base package) | Hypervisor, host-only networking, snapshots | Free, GPLv3 base package. *Do not install the Extension Pack.* It has a separate licence (PUEL) and nothing here needs it. | ~200 MB + VM RAM | You already use it; `VBoxManage` gives scriptable snapshots and start/stop. |
| **Ubuntu Server 24.04 LTS** | SIEM VM OS | Free | ~0.5 GB RAM idle | Supported by the Wazuh quickstart; LTS support well past this project. |
| **Kali Linux** | Attack simulation | Free | 2 GB RAM | Already installed; hydra/nmap preinstalled. |
| **Wazuh 4.14.x** (manager, indexer, dashboard) | SIEM + XDR-style agent, FIM, SCA, vulnerability detection, Active Response | Free. Manager/agent GPLv2, indexer/dashboard Apache 2.0. (Wazuh *Cloud* is paid; we don't use it.) | Official quickstart: 4 vCPU / 8 GiB / 50 GB for 1–25 agents. **Lab-tuned to 2 vCPU / 6 GB with a 2 GB heap for 2 agents.** | Open-source SIEM that SA adverts accept beside commercial SIEMs; teaches rules, decoders, correlation, ingestion and admin end to end; fits in 6 GB. |
| **Sysmon v15.x** (Sysinternals) | Detailed Windows process/network/file/registry telemetry | Free (Microsoft freeware) | <50 MB RAM | Industry-standard endpoint telemetry; close in concept to EDR data. |
| **SwiftOnSecurity sysmon-config** | Sysmon filtering | Free, open source | n/a | Well-known, noise-reduced baseline. *sysmon-modular* (Olaf Hartong) is the alternative. |
| **Suricata 8.0.x** + ET Open rules | Network IDS (Week 5 only) | Free (GPLv2); ET Open ruleset free | ~300–600 MB RAM with a trimmed ruleset | Network detection named in SA adverts (IDS/IPS, Snort-style rules); writes EVE JSON that Wazuh reads natively. |
| **Wireshark / tshark** | PCAP analysis on the host | Free (GPLv2) | ~300 MB RAM | Named in L2 and DFIR adverts. |
| **tcpdump** | Capture on Ubuntu / Kali | Free | negligible | Named in adverts; captures without a GUI. |
| **Python 3.12+** (Windows) | Scripts, AI SOC assistant | Free (PSF licence) | negligible | Standard-library only; nothing to install from PyPI for the core assistant. |
| **PowerShell 5.1 / 7** | Windows simulation and evidence collection | Free (built in) | n/a | Windows-side automation; SA adverts ask for it. |
| **Git + GitHub (public repo)** | Version control, detection-as-code, portfolio | Free | negligible | Detection-as-code appears in SA engineer adverts; GitHub free plan covers public repos. |
| **VS Code** | Editor | Free | ~300 MB RAM | Markdown preview with Mermaid. |
| **Ollama** (Windows) | Runs local LLMs | Free (MIT) | Model-dependent (below) | One installer, local REST API, JSON-schema structured output; nothing leaves the host. |
| **Local model: Qwen3.5 4B** (primary) | AI analysis | Free (Apache 2.0) | 3.3–4.0 GB download; ~4.5 GB RAM loaded | Strong 4B class model with a long context; Apache 2.0 licence. |
| **Local model: Qwen3.5 2B** (fallback / speed) | AI analysis when SOC-SIEM is running | Free (Apache 2.0) | 2.7–3.1 GB download | Fits next to SOC-SIEM; used to compare model size against accuracy. |
| **Local model: Gemma 3 4B** (comparison) | Week 8 model comparison | Free (Gemma terms, allow use with attribution) | ~3.3 GB | A different model family for the evaluation. Optional. |
| **sigma-cli** (pySigma) | Convert Sigma rules to KQL / SPL | Free (LGPL) | negligible | Vendor-neutral detection-as-code; shows the same rule logic in KQL and SPL. |
| **jq** | JSON filtering of Wazuh alerts | Free | negligible | Fast evidence extraction on SOC-SIEM. |
| **OBS Studio** | Demo video | Free (GPLv2) | ~400 MB RAM while recording | Records the Week 8 demo. |
| **Hayabusa** *(optional)* | Offline EVTX timeline with Sigma | Free, open source | ~200 MB | Lets you investigate when the SIEM is offline. |

## 3. Microsoft Sentinel, KQL, Defender and Splunk — honest free routes

SA adverts name Sentinel more than any other SIEM. You cannot operate Sentinel or Defender without a paid Azure/M365 tenant or a trial, and trials are excluded. So the lab teaches **the transferable parts** and labels them clearly.

| Technology | Hands-on use is free? | Genuinely free way to learn | What you may honestly claim |
|---|---|---|---|
| **KQL** | **Yes.** The *Azure Data Explorer free cluster* needs only a Microsoft account: no Azure subscription, no credit card. Microsoft also runs a free public *help* cluster with sample data. | Week 2: KQL basics on the help cluster. Weeks 3–4: ingest **your own exported lab alerts** into your free cluster and rewrite your detections in KQL. Optional: *Kusto Detective Agency* challenges. | "Wrote KQL hunting and detection queries against my own lab telemetry in Azure Data Explorer." |
| **Microsoft Sentinel** | No (needs a paid Azure subscription or trial) | Free Microsoft Learn SC-200 learning path (the learning content is free; the exam is paid and optional). Sigma → KQL conversion with the `microsoft_xdr` / Sentinel pipelines. | "Studied Sentinel concepts (analytics rules, incidents, playbooks) via SC-200 content and practised the KQL it uses." **Not** "used Sentinel". |
| **Microsoft Defender XDR / MDE** | No (licensed / trial) | Microsoft Learn modules; Defender Advanced Hunting table schemas (DeviceProcessEvents, DeviceNetworkEvents, ...) mapped against your Sysmon fields in your KQL notes. | "Mapped Sysmon telemetry to Defender Advanced Hunting schemas." |
| **Splunk** | **Yes, with limits.** Splunk Free does not expire, indexes up to 500 MB/day, single instance, no alerting or user accounts. A fresh install starts on a 60-day Enterprise trial; you switch to the Free licence group yourself. | *After* the 8 weeks, optionally: install Splunk on the host with all VMs off, switch to Free immediately, and practise SPL on exported lab JSON. `sigma-cli` gives SPL versions of your rules in the meantime. | "Practised SPL on Splunk Free." |

> **The ADX free cluster's terms:** one free cluster per user; Microsoft may delete it after a month or more of inactivity; Microsoft may change or end the free cluster programme; and you should not put personal or regulated data in it. **Only upload sanitised lab telemetry.** If Microsoft ever ends the programme, the KQL thread falls back to the public help cluster, and nothing else in the lab depends on it.

## 4. Considered and rejected

| Tool | Why not (for this hardware and goal) |
|---|---|
| Security Onion | Its standalone install needs far more RAM than a 16 GB host can spare next to a target VM. |
| Elastic Stack (separate) | Duplicates Wazuh's indexer; adds RAM; same skills. |
| Splunk during the 8 weeks | Can't run next to Wazuh in 16 GB; there's a trial-licence phase at install. Offered as optional afterwards. |
| TheHive / Cortex / MISP | Useful, but each needs several GB of RAM and would push past the two-VM limit. Markdown templates plus Git cover case management for a portfolio. |
| Shuffle SOAR | Docker-heavy; Wazuh Active Response and Python demonstrate the same automation concepts. |
| WSL2 | Forces VirtualBox onto Hyper-V and slows every VM. |
| Paid AI APIs (OpenAI, Anthropic, Gemini) | Excluded by the free-only rule. Also, sending lab telemetry off-host isn't needed. |
| Free *tiers* of cloud AI | Rate-limited and terms change; not "indefinitely free" with any certainty. |
| 7B–9B local models | Too slow on a mobile CPU with iGPU while VMs are running (tokens/sec too low for evaluation runs). Can be tried with all VMs off. |
| VirusTotal / AbuseIPDB **APIs** | The free web lookups are fine for manual enrichment, but API terms and quotas can change, so the core lab doesn't depend on them. Offline IOC matching uses Wazuh CDB lists. |

## 5. Recruiter-value assessment of each component

Scores: ✅ strong · ➖ moderate · ❌ weak

| Component | Industry relevance | Technical depth | Evidence | Practicality | Cost | Learning value | Interview value | Verdict |
|---|---|---|---|---|---|---|---|---|
| Wazuh SIEM build | ✅ | ✅ | ✅ | ✅ (6 GB) | ✅ | ✅ | ✅ | **Core** |
| Sysmon + Windows auditing | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| Custom detections + tuning | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| SSH/Windows auth investigation | ✅ | ➖ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| Endpoint persistence/execution | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| Suricata + PCAP | ✅ | ✅ | ✅ | ➖ (Week 5 only) | ✅ | ✅ | ✅ | **Core, time-boxed** |
| Phishing header analysis | ✅ | ➖ | ✅ | ✅ (no VMs) | ✅ | ✅ | ✅ | **Core** |
| Active Response containment | ✅ | ➖ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| KQL on ADX free cluster | ✅ (SA Sentinel demand) | ➖ | ✅ | ✅ (cloud, 0 local RAM) | ✅ | ✅ | ✅ | **Core thread** |
| Sigma + sigma-cli | ✅ (engineer roles) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **Core** |
| Local AI assistant + validator | ➖ (rising) | ✅ | ✅ | ➖ (CPU-bound) | ✅ | ✅ | ✅ | **Differentiator** |
| AI evaluation + injection tests | ➖ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | **Differentiator** |
| Vulnerability detection / SCA triage | ➖ | ➖ | ✅ | ✅ (built in) | ✅ | ➖ | ➖ | **Short exercise** |
| Splunk Free | ✅ | ➖ | ➖ | ❌ (RAM) | ➖ (trial at install) | ➖ | ➖ | **Optional, after Week 8** |
| Security Onion / MISP / TheHive | ➖ | ✅ | ✅ | ❌ | ✅ | ✅ | ➖ | **Excluded** |
