# Lab Architecture

[← Back to README](../README.md)

## 0. Design inputs

| Constraint | Value | Design consequence |
|---|---|---|
| Host RAM | 16 GB | About 10 GB for VMs at most; the host keeps about 6 GB. |
| Host CPU | 4 cores / 8 threads (Intel mobile class with UHD 620 graphics) | 2 vCPUs per VM; never give one VM more than 4 threads. Expect thermal throttling on a laptop. |
| GPU | Intel UHD Graphics 620 (integrated) | The local LLM runs **on the CPU**. Only 2–4B-parameter models are practical. |
| Hypervisor | Oracle VirtualBox | Host-only network + NAT. **Hyper-V/WSL2 must stay off**, or VirtualBox drops into slow compatibility mode. |
| Max simultaneous VMs | 2 (WSL excluded, but WSL also costs RAM) | Every exercise is designed for one or two VMs. WSL is **not** used. |
| Budget | R0 for software | Everything in [Technology Selection](02-technology-stack.md) is free indefinitely. |

### Why WSL is not used
WSL2 needs the Windows *Virtual Machine Platform*. When it (or Hyper-V, Windows Hypervisor Platform, or Memory Integrity / Core Isolation) is on, VirtualBox has to run its VMs on top of Hyper-V, and they get much slower. The VirtualBox manual's own advice is to turn those features off when running VirtualBox. Python, Git and Ollama all run natively on Windows, so WSL adds nothing here and costs RAM.

---

## 1. Machine roles

| Machine | Role | Services | RAM | vCPU | Disk (dynamic) | Runs headless? |
|---|---|---|---|---|---|---|
| **Windows host** | Analyst workstation | Browser (Wazuh dashboard), Git, Python 3, VS Code, Wireshark, **Ollama + local model**, AI SOC assistant, evidence store | keeps ≥ 6 GB | 4 threads left | ~10 GB for tools and the model | n/a |
| **SOC-SIEM** (Ubuntu Server 24.04 LTS) | SIEM + monitored Linux endpoint + (Week 5) network sensor | Wazuh 4.14.x all-in-one (manager, indexer, dashboard), sshd, Suricata 8 (Week 5 only), python3 http.server (Week 4 test only) | **6 GB** (indexer heap 2 GB) | 2 | 60 GB | **Yes**: start with `--type headless`, manage by SSH |
| **SOC-WIN** (your existing Windows VM) | Monitored Windows endpoint | Wazuh agent, Sysmon (SwiftOnSecurity config), Windows audit policy, PowerShell logging | **4 GB** (3.5 GB minimum) | 2 | 50 GB | No (GUI needed) |
| **SOC-KALI** (your existing Kali VM) | Authorised attack simulation | nmap, hydra, smbclient, curl, tcpdump | **2 GB** | 2 | existing | Can run with XFCE |

> **Why Ubuntu doubles as a target:** with a two-VM limit, a separate Linux endpoint would mean three VMs during the SSH scenario. Attacking the SIEM host is acceptable in an isolated lab but **would never happen in production**. This is written up as a known limitation in reports.

---

## 2. Allowed VM pairs

| Pair | VMs running | Approx. VM RAM | Host free | Used for |
|---|---|---|---|---|
| **P1** | SOC-SIEM + SOC-WIN | 10 GB | ~6 GB | Windows telemetry, Sysmon, Windows auth, endpoint investigations (Weeks 1, 2, 3B, 4) |
| **P2** | SOC-SIEM + SOC-KALI | 8 GB | ~8 GB | SSH brute force, nmap/Suricata, Active Response (Weeks 3A, 5, 6) |
| **P3** | SOC-SIEM only | 6 GB | ~10 GB | Rule writing, exports, KQL prep, AI with live data (Weeks 2, 6, 7) |
| **P4** | No VMs | 0 GB | ~14 GB | Ollama model runs, AI evaluation, PCAP analysis, phishing, report writing (Weeks 5, 6, 7, 8) |
| ~~SOC-WIN + SOC-KALI~~ | — | — | — | **Not used.** Without the SIEM the attack would produce no centralised telemetry. |

> **Rule:** SOC-SIEM + Ollama only when Ollama runs the smaller model (`qwen3.5:2b`); with the 4B model, shut SOC-SIEM down first. Check Task Manager → Memory before starting; stay under 85% committed.

---

## 3. Network design

| Network | VirtualBox type | Subnet | Purpose |
|---|---|---|---|
| **LabNet** | Host-only adapter (`VirtualBox Host-Only Ethernet Adapter`) | `192.168.56.0/24` | All lab traffic. No internet. Host reaches dashboard. |
| **Updates** | NAT (adapter 2) | VirtualBox default `10.0.x.x` | Package installs only. **Cable disconnected** during attack simulations. |

| Host | IP | Notes |
|---|---|---|
| Windows host | `192.168.56.1` | VirtualBox host-only adapter IP |
| SOC-SIEM | `192.168.56.10` | Static (netplan) |
| SOC-WIN | `192.168.56.20` | Static (adapter settings) |
| SOC-KALI | `192.168.56.30` | Static (NetworkManager) |

### Isolation rules
1. Attack simulations only run when **every VM's NAT adapter is disconnected** (VirtualBox → Settings → Network → Adapter 2 → untick *Cable connected*, or `VBoxManage controlvm <vm> setlinkstate2 off`).
2. Host-only DHCP server is disabled; static IPs only, so evidence IPs never change.
3. No bridged adapters, ever. Bridged would put Kali on your home/office network.
4. SOC-SIEM firewall (`ufw`) allows only: 22/tcp, 443/tcp, 1514/tcp, 1515/tcp, 55000/tcp from `192.168.56.0/24`.
5. The host's Ollama listens on `127.0.0.1:11434` only. It is never exposed to the lab network.
6. Phishing samples and public PCAPs are opened only as text or in Wireshark. Attachments are never executed and URLs never visited.

### Ports
| Port | Protocol | From → To | Purpose |
|---|---|---|---|
| 1514 | TCP | Agents → SOC-SIEM | Event forwarding |
| 1515 | TCP | Agents → SOC-SIEM | Agent enrolment |
| 443 | TCP | Host → SOC-SIEM | Wazuh dashboard |
| 55000 | TCP | Host → SOC-SIEM | Wazuh server API (optional) |
| 22 | TCP | Host/Kali → SOC-SIEM | SSH admin / simulated attack |
| 11434 | TCP | Host loopback only | Ollama API |

---

## 4. Architecture diagram

```mermaid
flowchart LR
    subgraph HOST["Windows host - 16 GB RAM, 4C/8T, iGPU"]
        BR["Browser<br/>Wazuh dashboard"]
        OL["Ollama<br/>local model on CPU<br/>127.0.0.1:11434"]
        AI["ai-soc assistant<br/>Python, stdlib only"]
        EV[("Git repo +<br/>evidence store<br/>SHA-256 hashed")]
        WS["Wireshark<br/>PCAP analysis"]
    end

    subgraph LAB["VirtualBox host-only LabNet 192.168.56.0/24 - no internet"]
        SIEM["SOC-SIEM - Ubuntu Server 24.04<br/>192.168.56.10<br/>Wazuh manager + indexer + dashboard<br/>sshd, Suricata in Week 5"]
        WIN["SOC-WIN - Windows VM<br/>192.168.56.20<br/>Wazuh agent + Sysmon"]
        KALI["SOC-KALI - attacker<br/>192.168.56.30<br/>nmap, hydra"]
    end

    WIN -- "1514/1515 TCP events" --> SIEM
    KALI -. "authorised simulations<br/>SSH, scans" .-> SIEM
    BR -- "HTTPS 443" --> SIEM
    SIEM -- "scp alert exports" --> EV
    EV --> AI
    AI -- "evidence pack JSON" --> OL
    OL -- "structured draft" --> AI
    AI -- "validated draft + human review" --> EV
    WS --> EV
```

Pairs are mutually exclusive: SOC-WIN and SOC-KALI are never on at the same time.

---

## 5. Log collection

| Source | Collected by | Channel / file | Arrives in Wazuh as |
|---|---|---|---|
| Windows Security log | Wazuh agent (eventchannel) | `Security` | `win.system.eventID`, `win.eventdata.*` |
| Sysmon | Wazuh agent (eventchannel) | `Microsoft-Windows-Sysmon/Operational` | Sysmon rule groups (`sysmon_event1`, ...) |
| PowerShell | Wazuh agent (eventchannel) | `Microsoft-Windows-PowerShell/Operational` (4104 Script Block) | `win.eventdata.scriptBlockText` |
| Windows System | Wazuh agent | `System` | Service installs (7045) |
| Windows FIM | Wazuh syscheck | `C:\Users\Public`, Startup folders | `syscheck.*` |
| Ubuntu auth | Wazuh manager (local agent 000) | `/var/log/auth.log` | sshd/sudo/PAM rules |
| Ubuntu FIM | Wazuh syscheck | `/etc`, `/usr/bin`, `/root/.ssh` | `syscheck.*` |
| Suricata (Week 5) | Wazuh manager | `/var/log/suricata/eve.json` (JSON) | `data.alert.*`, `data.src_ip` |
| Vulnerability / SCA | Wazuh modules | built-in | Vulnerability and SCA dashboards |

Wazuh writes every alert to `/var/ossec/logs/alerts/alerts.json` on SOC-SIEM, as well as indexing it. **That file is the primary evidence export source.** It survives even when the dashboard or indexer is broken.

---

## 6. Evidence storage

```
C:\SOC-Lab\soc-home-lab\             ← Git repo (public on GitHub after sanitising)
  evidence\                          ← NOT committed raw; see evidence/README.md
    raw\INV-01\...                   ← exports, EVTX, PCAP (git-ignored)
    hashes\INV-01-sha256.txt         ← committed: proves integrity
    sanitised\INV-01\...             ← committed: small, redacted excerpts
  screenshots\week-0X\               ← committed: PNGs named per guide
  investigations\INV-01-...\report.md
```

1. Every export is hashed with SHA-256 **as soon as it reaches the host** (`Get-FileHash -Algorithm SHA256`) and the hash is appended to the case hash log.
2. Raw evidence is never edited. Analysis works on copies.
3. Before publishing, `sanitised/` copies have real usernames, host names and any non-lab IPs replaced.
4. Each report has an **Evidence Index** linking every claim to a file plus hash.

---

## 7. Investigating when the SIEM is offline

The SIEM is offline whenever SOC-SIEM is shut down to free RAM, or if Wazuh breaks. Analysis continues with:

| Need | Offline method |
|---|---|
| Windows events | `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=...}` on SOC-WIN; export with `wevtutil epl Security C:\evidence\security.evtx` |
| Sysmon | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational'` |
| Linux | `journalctl -u ssh --since ...`, `grep sshd /var/log/auth.log` |
| Past Wazuh alerts | `alerts.json` already exported to the host (JSONL) |
| Timeline | Python/`jq` over exported JSONL; optional **Hayabusa** (free, open-source) on EVTX exports on the host |
| Network | Wireshark/tshark on saved PCAPs |
| AI analysis | Runs entirely from exported evidence packs, with no live SIEM |

Wazuh agents buffer only briefly while the manager is down. **Do not assume events generated while SOC-SIEM was off will reach the SIEM later.** Collect them locally instead.

---

## 8. Safe shutdown procedure

Order matters: shut down agents before the manager, and the indexer cleanly.

```powershell
# On the host, PowerShell (add VirtualBox to PATH once - see Week 1)
VBoxManage controlvm "SOC-WIN"  acpipowerbutton      # graceful Windows shutdown
VBoxManage controlvm "SOC-KALI" acpipowerbutton
# On SOC-SIEM first, optional but cleanest:
#   sudo systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer
VBoxManage controlvm "SOC-SIEM" acpipowerbutton
VBoxManage list runningvms                            # should print nothing
```

- **Never** use *Power off* (pull the plug) on SOC-SIEM unless it is frozen. It can corrupt indexer shards.
- Use *Save state* only on SOC-WIN/KALI, never on SOC-SIEM (clock drift breaks event timestamps after restore).
- `scripts/windows/Lab-Control.ps1` wraps all of this (`.\Lab-Control.ps1 -Pair P1 -Action Start`).

---

## 9. Keeping resource use down

1. **Headless SIEM:** `VBoxManage startvm "SOC-SIEM" --type headless` saves the GUI overhead; manage it by SSH from Windows Terminal.
2. **Ubuntu Server, not Desktop.** If your existing Ubuntu VM is Desktop, Week 1 lets you either rebuild it as Server (recommended) or disable the GUI (`systemctl set-default multi-user.target`).
3. **Indexer heap = 2 GB** in `/etc/wazuh-indexer/jvm.options` (Week 1).
4. **Short retention:** an index lifecycle policy deletes alert indices older than 30 days (Week 1, optional).
5. **Sysmon config with sensible filtering** (SwiftOnSecurity) instead of "log everything".
6. **Suricata only in Week 5**, with a reduced ruleset, then `systemctl disable --now suricata`.
7. **Ollama:** set `OLLAMA_KEEP_ALIVE=2m` so the model unloads from RAM when idle; `num_ctx` 8192, not the model maximum.
8. **Host hygiene:** close browser tabs, Teams and so on while running P1. Plug the laptop in and use the *Best performance* power mode.
9. **Snapshots:** keep at most 3 per VM; delete old ones (`VBoxManage snapshot <vm> delete <name>`) to save disk.
10. Check **Task Manager → Performance → Memory** before starting a second VM. If committed memory is above 85%, don't start it.
