# Week 1 — Build the SOC Infrastructure

[← Roadmap](../docs/03-roadmap.md) · [README](../README.md) · Next: [Week 2 →](Week-02-Detection-Engineering.md)

## A. Purpose
A SOC is only as good as its telemetry. This week you build the platform every later investigation depends on: an isolated network, a Wazuh SIEM, a Windows endpoint with Sysmon and proper audit policy, and Linux log collection. You will also **prove** that events flow end to end. In a real SOC, "the agent shows Active" is not proof that logs arrive; checking ingestion is a daily L1/L2 task, and SA SOC Engineer adverts list "troubleshoot log ingestion" as a duty.

## B. Learning objectives
By the end of this week you can explain and demonstrate:
- VirtualBox host-only vs NAT networking, and why bridged mode is excluded.
- Wazuh components (manager, indexer, dashboard, agent) and how an event becomes an alert.
- The difference between **events** (archives) and **alerts** (rule matches at level ≥ 3).
- Windows advanced audit policy, command-line process auditing, and PowerShell script-block logging.
- What Sysmon adds over native Windows logs, and how its config filters noise.
- How to verify ingestion from three directions: endpoint, manager CLI, and dashboard.

## C. Prerequisites
- VirtualBox installed on the Windows host; your existing Windows, Ubuntu and Kali VMs.
- About 100 GB free disk on the host (checked in Step 1).
- Admin rights on the host. Internet access for downloads.
- 10–12 hours this week.

## D. Machines and resources

| Steps | Machines running | Approx. VM RAM | Network |
|---|---|---|---|
| 1–4 | Host only | 0 | — |
| 5–13 | SOC-SIEM | 6 GB | NAT connected (installs) + host-only |
| 14–20 | SOC-SIEM + SOC-WIN (**P1**) | 10 GB | NAT connected for downloads, then disconnected for tests |
| 21 | SOC-SIEM + SOC-KALI (**P2**); **shut SOC-WIN down first** | 8 GB | host-only only |
| 22–24 | Host (VMs shut down for snapshots) | 0 | — |

Software this week: VirtualBox, Ubuntu Server 24.04 LTS ISO (if rebuilding), Wazuh 4.14.x, Sysmon v15.x, SwiftOnSecurity sysmon-config, Git, Python 3.12+, VS Code, Wireshark.

---

## E. Step-by-step implementation

> **Convention:** `PS host>` = PowerShell (as Administrator) on the Windows host. `PS win>` = PowerShell (as Administrator) inside SOC-WIN. `siem$` = SOC-SIEM shell. `kali$` = Kali shell. Replace values in `<angle brackets>`.

### Step 1 — Baseline the host and inventory your VMs

**What:** Record exactly what hardware, Windows features and VMs you have.
**Why:** Every later decision depends on it: whether Hyper-V is slowing VirtualBox, whether your Ubuntu VM is Desktop or Server, and how much disk is free. The output is also your first evidence file.

```powershell
PS host> New-Item -ItemType Directory -Force C:\SOC-Lab\evidence-local | Out-Null
PS host> $out = "C:\SOC-Lab\evidence-local\W1-host-baseline.txt"
PS host> & {
  "=== Date ==="; Get-Date -Format o
  "=== OS ==="; Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture | Format-List
  "=== CPU ==="; Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, VirtualizationFirmwareEnabled | Format-List
  "=== RAM (GB) ==="; [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,1)
  "=== Disk free (GB) ==="; Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}, @{n='UsedGB';e={[math]::Round($_.Used/1GB,1)}} | Format-Table -AutoSize
  "=== Hypervisor launch type ==="; bcdedit /enum | Select-String hypervisorlaunchtype
  "=== Hyper-V related optional features ==="; Get-WindowsOptionalFeature -Online | Where-Object { $_.FeatureName -match 'Hyper-V|VirtualMachinePlatform|HypervisorPlatform|Microsoft-Windows-Subsystem-Linux' } | Select-Object FeatureName, State | Format-Table -AutoSize
  "=== Memory Integrity (HVCI) ==="; (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue).SecurityServicesRunning
  "=== VirtualBox ==="; & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" --version
  "=== VMs ==="; & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list vms
} *>&1 | Tee-Object -FilePath $out
```

Then, for **each** VM name printed, run:
```powershell
PS host> & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" showvminfo "<VM name>" --machinereadable | Select-String '^(name|ostype|memory|cpus|nic1|nic2|hostonlyadapter1|SATA.*vdi|"SATA)' | Tee-Object -Append $out
```

**Important parts:** `VirtualizationFirmwareEnabled` must be `True` (VT-x on in BIOS). `hypervisorlaunchtype Auto` or any *Enabled* Hyper-V / VirtualMachinePlatform feature means VirtualBox will run in slow mode. `SecurityServicesRunning` containing `2` means Memory Integrity (HVCI) is on, which also uses the Hyper-V hypervisor.

**Expected output:** OS caption, a CPU like `Intel(R) Core(TM) i5-8250U`, RAM `~15.8`, a VirtualBox version `7.x.y`, and a list of your three VMs with their UUIDs.

**Confirm success:** the file `W1-host-baseline.txt` exists and has every section filled in.

**Troubleshooting:**
- *`VBoxManage` not found* → VirtualBox installed elsewhere; find it with `Get-ChildItem 'C:\Program Files' -Recurse -Filter VBoxManage.exe -ErrorAction SilentlyContinue`.
- *`Get-WindowsOptionalFeature` access denied* → run PowerShell as Administrator.

📸 No screenshot. The text file is the evidence.

---

### Step 2 — Make sure Hyper-V is not slowing VirtualBox (only if Step 1 showed it on)

**What:** Turn off the Windows hypervisor features that force VirtualBox into compatibility mode.
**Why:** With Hyper-V, Virtual Machine Platform, Windows Hypervisor Platform or Memory Integrity active, VirtualBox runs VMs through Hyper-V ("NEM" mode, shown as a **green turtle** icon in the VM status bar). On a 4-core laptop that can make Wazuh unusably slow.

> ⚠️ **Discuss with me before doing this.** It disables WSL2, Docker Desktop, Windows Sandbox and possibly Memory Integrity, and needs a reboot. It's fully reversible (commands below), but it changes your host's security posture.

```powershell
PS host> bcdedit /set hypervisorlaunchtype off
PS host> Disable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -NoRestart
PS host> Disable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart
PS host> Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -NoRestart   # Pro/Enterprise only; error on Home is fine
# Memory Integrity: Windows Security > Device security > Core isolation details > Memory integrity = Off (GUI)
PS host> Restart-Computer
```

**Reverse later:** `bcdedit /set hypervisorlaunchtype auto` and re-enable the same features.

**Confirm success:** re-run the Step 1 hypervisor section; there's no turtle icon when a VM runs; `VBox.log` (VM → right-click → Show Log) has **no** line containing `NEM`.

---

### Step 3 — Prepare the host toolchain and project repository

**What:** Install the free host tools and create the Git repository.
**Why:** The host is your analyst workstation, where evidence, scripts and the AI assistant live.

```powershell
PS host> winget install --id Git.Git -e --source winget
PS host> winget install --id Python.Python.3.12 -e --source winget
PS host> winget install --id Microsoft.VisualStudioCode -e --source winget
PS host> winget install --id WiresharkFoundation.Wireshark -e --source winget
# Close and reopen PowerShell so PATH updates, then:
PS host> git --version; python --version
PS host> [Environment]::SetEnvironmentVariable("Path", $env:Path + ";C:\Program Files\Oracle\VirtualBox", "User")
```

Wireshark's installer offers **Npcap**. Npcap is free for personal use on a limited number of systems, which covers this lab. Read its licence screen.

Unzip this repository to `C:\SOC-Lab\soc-home-lab`, then:
```powershell
PS host> cd C:\SOC-Lab\soc-home-lab
PS host> git init -b main
PS host> git config user.name "<Your Name>"; git config user.email "<you@example.com>"
PS host> git add . ; git commit -m "Initial lab documentation"
PS host> Move-Item C:\SOC-Lab\evidence-local\W1-host-baseline.txt .\evidence\raw\W1\ -Force -ErrorAction SilentlyContinue
```
(Create `evidence\raw\W1` first with `New-Item -ItemType Directory -Force .\evidence\raw\W1`. Raw evidence is git-ignored.)

**Confirm success:** `git log --oneline` shows one commit; `python --version` prints 3.12+.

---

### Step 4 — Configure the isolated host-only network

**What:** One host-only network `192.168.56.0/24` with no DHCP.
**Why:** It isolates attack traffic from your home network while letting the host reach the dashboard. Static IPs keep evidence consistent.

```powershell
PS host> VBoxManage list hostonlyifs
```
Note the `Name:` (usually `VirtualBox Host-Only Ethernet Adapter`). If none exists: `VBoxManage hostonlyif create`.

```powershell
PS host> VBoxManage hostonlyif ipconfig "VirtualBox Host-Only Ethernet Adapter" --ip 192.168.56.1 --netmask 255.255.255.0
PS host> VBoxManage dhcpserver modify --interface="VirtualBox Host-Only Ethernet Adapter" --disable
PS host> VBoxManage list hostonlyifs | Select-String "IPAddress|Name:"
PS host> VBoxManage list dhcpservers
```
GUI alternative: *File → Tools → Network Manager → Host-only Networks*: set IPv4 `192.168.56.1/24`, untick *Enable Server* under DHCP.

**Expected:** `IPAddress: 192.168.56.1`; the DHCP server for that interface shows `Enabled: No`.
**Troubleshooting:** *"VERR_INTNET_FLT_IF_NOT_FOUND"* when a VM starts later → re-create the adapter in Network Manager and reattach the VM NICs. 

📸 **Screenshot W1-01:** Network Manager showing the host-only network with `192.168.56.1/24` and DHCP disabled → `screenshots/week-01/W1-01-hostonly-network.png`. *Proves:* the lab network is isolated and statically addressed.

---

### Step 5 — Prepare the SOC-SIEM VM (Ubuntu Server 24.04 LTS)

**Decision point (based on Step 1):**
- If your Ubuntu VM is **Ubuntu Server 22.04/24.04 with ≥ 50 GB disk** → reuse it: rename it to `SOC-SIEM`.
- If it is **Ubuntu Desktop** or has **< 50 GB disk** → **recommended:** create a new VM from the Ubuntu Server 24.04 LTS ISO (Desktop's GNOME alone uses 1–1.5 GB RAM). Keep the old VM; don't delete anything without discussing it with me.

**Create new (recommended):** VirtualBox → *New* → Name `SOC-SIEM`, ISO `ubuntu-24.04.x-live-server-amd64.iso`, tick *Skip Unattended Installation*, RAM 6144 MB, CPUs 2, disk 60 GB (dynamically allocated). In the Ubuntu installer: choose *Ubuntu Server (minimized)* **off** (standard), enable *Install OpenSSH server*, username `socadmin`, hostname `soc-siem`. Skip snaps.

**Then (VM powered off) set NICs and resources:**
```powershell
PS host> VBoxManage modifyvm "SOC-SIEM" --memory 6144 --cpus 2 --nic1 hostonly --hostonlyadapter1 "VirtualBox Host-Only Ethernet Adapter" --nic2 nat --audio-enabled off --usb-ohci off
PS host> VBoxManage showvminfo "SOC-SIEM" --machinereadable | Select-String '^(memory|cpus|nic1|nic2)='
```
`--nic1 hostonly` makes adapter 1 the lab network (it appears as `enp0s3`); adapter 2 is NAT for updates (`enp0s8`). Audio/USB off saves resources.

**Expected:** `memory=6144`, `cpus=2`, `nic1="hostonly"`, `nic2="nat"`.

If reusing a **Desktop** VM, disable the GUI after first boot: `sudo systemctl set-default multi-user.target && sudo reboot`.

---

### Step 6 — Static IP, hostname, time and updates on SOC-SIEM

Start it headless and log in at the console the first time (VirtualBox window → *Show*), or start it normally just this once.

```bash
siem$ ip -br a          # identify interfaces: expect enp0s3 (host-only) and enp0s8 (NAT)
siem$ ls /etc/netplan/
siem$ sudo mkdir -p /root/netplan-backup && sudo cp /etc/netplan/*.yaml /root/netplan-backup/
siem$ sudo rm /etc/netplan/*.yaml
siem$ sudo tee /etc/netplan/50-soc-lab.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: false
      addresses: [192.168.56.10/24]
    enp0s8:
      dhcp4: true
      dhcp4-overrides:
        route-metric: 200
EOF
siem$ sudo chmod 600 /etc/netplan/50-soc-lab.yaml
siem$ sudo netplan try      # press ENTER within 120 s to keep it
```
- `enp0s3` gets **no gateway**: the lab network must not route anywhere.
- `enp0s8` (NAT) supplies internet only while its "cable" is connected.
- `netplan try` rolls back automatically if you lose connectivity. The backup copy lets you restore the original file.

```bash
siem$ sudo hostnamectl set-hostname soc-siem
siem$ sudo timedatectl set-timezone Africa/Johannesburg
siem$ timedatectl | grep -E "Time zone|synchronized"
siem$ sudo apt update && sudo apt full-upgrade -y
siem$ sudo apt install -y curl jq tcpdump ufw openssh-server net-tools
siem$ sudo reboot
```

**Expected:** `ip -br a` shows `enp0s3 UP 192.168.56.10/24`; `System clock synchronized: yes`.
**Confirm from the host:** `PS host> Test-NetConnection 192.168.56.10 -Port 22` → `TcpTestSucceeded : True`.

**Troubleshooting:**
- Interface names differ (e.g. `enp0s17`) → use the names from `ip -br a` in the YAML.
- `Test-NetConnection` fails → the VM's adapter 1 isn't attached to the host-only adapter (re-check Step 5), or the Windows host firewall profile is blocking. ICMP doesn't matter, but TCP 22 must work.
- Time not synchronised → `sudo timedatectl set-ntp true` (needs NAT). **Accurate time is evidence integrity.** Wrong clocks break timelines.

From now on, administer SOC-SIEM from Windows Terminal: `PS host> ssh socadmin@192.168.56.10`, and start it with `VBoxManage startvm "SOC-SIEM" --type headless`.

---

### Step 7 — Snapshot the clean base OS

```powershell
PS host> VBoxManage controlvm "SOC-SIEM" acpipowerbutton
PS host> Start-Sleep 30; VBoxManage list runningvms
PS host> VBoxManage snapshot "SOC-SIEM" take "W1-base-os" --description "Ubuntu 24.04 updated, static IP 192.168.56.10, no Wazuh"
PS host> VBoxManage snapshot "SOC-SIEM" list
```
**Why:** if the Wazuh install goes wrong, you revert in seconds instead of reinstalling.

---

### Step 8 — Install Wazuh (all-in-one)

**What:** Install manager, indexer and dashboard on one host with the official installation assistant.
**Why:** The all-in-one install is Wazuh's documented single-node deployment, and it's appropriate for 1–25 agents.

```bash
PS host> VBoxManage startvm "SOC-SIEM" --type headless
PS host> ssh socadmin@192.168.56.10
siem$ curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
siem$ less wazuh-install.sh        # skim it: never run a script you have not looked at (q to quit)
siem$ sudo bash ./wazuh-install.sh -a 2>&1 | tee ~/wazuh-install.log
```
- `-a` = all-in-one (indexer + server + dashboard).
- `tee` keeps a log for troubleshooting and evidence.
- Takes 10–25 minutes on this hardware. Don't close the SSH session.

**Expected output (end):**
```
INFO: --- Summary ---
INFO: You can access the web interface https://<wazuh-dashboard-ip>:443
    User: admin
    Password: <generated-password>
INFO: Installation finished.
```
**Store the password** in a password manager immediately. If you lose it:
```bash
siem$ sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```

**Stop accidental Wazuh upgrades** (an upgrade must be planned so manager, indexer, dashboard and agents stay version-compatible):
```bash
siem$ sudo sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list && sudo apt update
```

**Troubleshooting:**
- *"The system does not meet the recommended hardware requirements"* → our 2 vCPU / 6 GB is below Wazuh's recommended sizing. Re-run with `sudo bash ./wazuh-install.sh -a -i` (`-i` = ignore the hardware check). Document this as a deliberate lab sizing decision.
- *Install fails midway* → `sudo bash ./wazuh-install.sh -a -o` overwrites the partial install, or revert to snapshot `W1-base-os`.
- *Download errors* → the NAT adapter is disconnected; reconnect it in VirtualBox (Devices → Network → Adapter 2 → Connect).

---

### Step 9 — Tune the indexer memory and verify all services

**What:** Pin the OpenSearch-based indexer's Java heap to 2 GB.
**Why:** In a 6 GB VM, the indexer, manager and dashboard compete for RAM. 2 GB of heap is enough for two agents and leaves room for everything else.

```bash
siem$ sudo grep -nE '^-Xm[sx]' /etc/wazuh-indexer/jvm.options
siem$ sudo sed -i -E 's/^-Xms[0-9]+[gGmM]/-Xms2g/; s/^-Xmx[0-9]+[gGmM]/-Xmx2g/' /etc/wazuh-indexer/jvm.options
siem$ sudo grep -nE '^-Xm[sx]' /etc/wazuh-indexer/jvm.options      # expect -Xms2g and -Xmx2g
siem$ sudo systemctl restart wazuh-indexer && sleep 40
siem$ systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard
siem$ free -h
siem$ sudo /var/ossec/bin/wazuh-control status
```
`-Xms` and `-Xmx` must be equal so Java doesn't resize the heap at runtime.

**Expected:** three lines of `active`; `wazuh-control status` lists `wazuh-analysisd is running...`, `wazuh-remoted is running...` and so on; `free -h` shows ≥ 600 MB available.

**Check indexer health:**
```bash
siem$ curl -sk -u admin:'<password>' https://127.0.0.1:9200/_cluster/health?pretty | grep -E '"status"|number_of_nodes'
```
**Expected:** `"status" : "green"` (yellow is acceptable on a single node) and `"number_of_nodes" : 1`.

**Troubleshooting:** indexer won't start → `sudo journalctl -u wazuh-indexer -n 50 --no-pager`; a `jvm.options` typo is the usual cause.

---

### Step 10 — Firewall SOC-SIEM

```bash
siem$ sudo ufw default deny incoming
siem$ sudo ufw default allow outgoing
siem$ for p in 22 443 1514 1515 55000; do sudo ufw allow from 192.168.56.0/24 to any port $p proto tcp; done
siem$ sudo ufw enable
siem$ sudo ufw status numbered
```
**Why:** least privilege. Only the lab subnet can reach the SIEM's services.
**Expected:** 5 ALLOW rules from `192.168.56.0/24`; `Status: active`. Your SSH session stays up because 22 is allowed **before** enabling.

---

### Step 11 — Log in to the dashboard

On the host, open `https://192.168.56.10`. Accept the self-signed certificate warning (expected: the installer generated its own CA). Log in as `admin`.

📸 **Screenshot W1-02:** Wazuh dashboard home after login, with the URL bar showing `192.168.56.10` → `screenshots/week-01/W1-02-dashboard-login.png`. *Proves:* the SIEM is installed and reachable over the isolated network.

**Troubleshooting:** "Wazuh dashboard server is not ready yet" → wait 2 minutes after boot; if it persists, `sudo systemctl restart wazuh-dashboard`, then check `sudo journalctl -u wazuh-dashboard -n 50`.

---

### Step 12 — Verify Linux log collection on the manager itself

**What:** Prove that SOC-SIEM's own `auth.log` is analysed (the manager acts as agent `000`).

```bash
siem$ sudo grep -n -A2 "auth.log" /var/ossec/etc/ossec.conf || sudo grep -n -A3 "journald" /var/ossec/etc/ossec.conf
siem$ ssh -o StrictHostKeyChecking=no nosuchuser@127.0.0.1    # type any password 2 times, then Ctrl+C
siem$ sudo tail -n 200 /var/ossec/logs/alerts/alerts.json | jq -c 'select(any(.rule.groups[]?; . == "sshd")) | {ts:.timestamp, id:.rule.id, lvl:.rule.level, desc:.rule.description, user:.data.srcuser}'
```
**Expected:** a `<localfile>` block for `/var/log/auth.log` (or a journald block); one or more JSON lines such as `"desc":"sshd: Attempt to login using a non-existent user"`.

In the dashboard: **Threat Hunting / Discover** (menu names vary slightly by version) → query `rule.groups:sshd` → set time to *Last 15 minutes*.

📸 **Screenshot W1-03:** Discover showing the sshd non-existent-user alert with `agent.id: 000` and `rule.id` visible → `screenshots/week-01/W1-03-linux-ingestion.png`. *Proves:* Linux auth logs are collected, decoded and alerted on.

**Troubleshooting:** nothing in `alerts.json` → `ls -l /var/log/auth.log` (if missing, rsyslog isn't installed: `sudo apt install rsyslog`); then `sudo systemctl restart wazuh-manager`.

---

### Step 13 — Snapshot Wazuh installed

```powershell
PS host> ssh socadmin@192.168.56.10 "sudo systemctl stop wazuh-dashboard wazuh-manager wazuh-indexer"
PS host> VBoxManage controlvm "SOC-SIEM" acpipowerbutton; Start-Sleep 30
PS host> VBoxManage snapshot "SOC-SIEM" take "W1-wazuh-installed"
PS host> VBoxManage startvm "SOC-SIEM" --type headless
```
(You'll replace this with `W1-wazuh-verified` in Step 22 and delete it then.)

---

### Step 14 — Prepare SOC-WIN (network, name, profile)

VM powered off:
```powershell
PS host> VBoxManage modifyvm "<your Windows VM name>" --name "SOC-WIN"
PS host> VBoxManage modifyvm "SOC-WIN" --memory 4096 --cpus 2 --nic1 hostonly --hostonlyadapter1 "VirtualBox Host-Only Ethernet Adapter" --nic2 nat --audio-enabled off
PS host> VBoxManage startvm "SOC-WIN"
```
(Use `--memory 3584` if the host struggles; Windows 11 officially wants 4 GB.)

Inside SOC-WIN:
```powershell
PS win> Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status
```
Match the MAC with VirtualBox → SOC-WIN → Settings → Network → Adapter 1 (MAC shown under *Advanced*, written without dashes). Use that adapter's `Name` below (often `Ethernet`; NAT is then `Ethernet 2`).

```powershell
PS win> $lab = "Ethernet"      # <-- the host-only adapter name
PS win> New-NetIPAddress -InterfaceAlias $lab -IPAddress 192.168.56.20 -PrefixLength 24
PS win> Set-NetConnectionProfile -InterfaceAlias $lab -NetworkCategory Private
PS win> Rename-Computer -NewName "SOC-WIN" -Restart
```
No default gateway on the lab adapter, for the same reason as SOC-SIEM.

After reboot:
```powershell
PS win> Test-NetConnection 192.168.56.10 -Port 443
PS win> w32tm /query /status | Select-String "Source|Last Successful"
PS win> tzutil /s "South Africa Standard Time"; tzutil /g
```
**Expected:** `TcpTestSucceeded : True`; timezone `South Africa Standard Time`.

---

### Step 15 — Create lab accounts on SOC-WIN

```powershell
PS win> $pw = Read-Host -AsSecureString "Password for labuser"
PS win> New-LocalUser -Name "labuser" -Password $pw -FullName "Lab Standard User" -Description "SOC lab test account"
PS win> Add-LocalGroupMember -Group "Users" -Member "labuser"
```
**Why:** attack simulations in Weeks 3–4 target `labuser`, never your real account. Using a dedicated test identity is also how real purple-team tests are run.

---

### Step 16 — Windows audit policy, command-line auditing, PowerShell logging

**What:** Turn on the Windows events a SOC depends on.
**Why:** Windows' default audit policy misses process creation (4688), command lines and script blocks, and those are central to Weeks 3–4.

```powershell
PS win> $sub = "Credential Validation","Logon","Logoff","Account Lockout","Special Logon","Other Logon/Logoff Events",
              "User Account Management","Security Group Management","Process Creation",
              "Other Object Access Events","Security System Extension","Audit Policy Change"
PS win> foreach ($s in $sub) { auditpol /set /subcategory:"$s" /success:enable /failure:enable }
PS win> reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
PS win> reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
PS win> wevtutil sl Security /ms:209715200
PS win> wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:104857600
PS win> auditpol /get /category:* | Select-String "Logon|Process Creation|Account Lockout|User Account Management|Other Object Access"
```
- `Other Object Access Events` → 4698 *scheduled task created* (Week 4).
- `Security System Extension` → 4697 *service installed*.
- `ProcessCreationIncludeCmdLine_Enabled` → 4688 includes the full command line.
- Script Block Logging → 4104 records the PowerShell code that actually ran, even after decoding `-EncodedCommand`.
- `/ms:` raises the log size (200 MB / 100 MB) so evidence isn't overwritten.

**Expected:** each subcategory shows `Success and Failure`.

**Troubleshooting:** *"Error 0x00000057: The parameter is incorrect"* → non-English Windows uses translated subcategory names. List them with `auditpol /list /subcategory:* /r` and use the GUIDs.

📸 **Screenshot W1-04:** the `auditpol /get` output with Logon, Process Creation, Account Lockout and User Account Management = Success and Failure → `screenshots/week-01/W1-04-audit-policy.png`. *Proves:* the endpoint generates the security events your detections depend on.

---

### Step 17 — Install Sysmon with the SwiftOnSecurity configuration

**Windows 11 note:** newer Windows 11 builds include an optional built-in Sysmon feature. **Use only one Sysmon.** This lab uses the standalone Sysinternals build, so if the built-in feature is turned on (Settings → System → Optional features → search "Sysmon"), turn it off first.

```powershell
PS win> New-Item -ItemType Directory -Force C:\Tools\Sysmon | Out-Null; cd C:\Tools\Sysmon
PS win> Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
PS win> Expand-Archive Sysmon.zip -DestinationPath . -Force
PS win> Get-AuthenticodeSignature .\Sysmon64.exe | Format-List Status, SignerCertificate
PS win> Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig.xml
PS win> Get-FileHash .\Sysmon64.exe, .\sysmonconfig.xml -Algorithm SHA256 | Format-Table -AutoSize
PS win> .\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
```
- Checking the Authenticode signature confirms the binary is genuinely Microsoft-signed (`Status: Valid`). That is basic supply-chain hygiene.
- Record both SHA-256 hashes in your Week 1 notes.
- `-i <config>` installs the service and driver with the filtering config.

**Verify:**
```powershell
PS win> Get-Service Sysmon64
PS win> whoami /all | Out-Null
PS win> Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-Table TimeCreated, Id, Message -Wrap
```
**Expected:** `Running`; recent events with `Id 1` (Process Create) whose message includes `Image: C:\Windows\System32\whoami.exe`.

**Troubleshooting:** "Event log not found" → the install failed; check the output of `Sysmon64.exe -i`. To reconfigure later: `.\Sysmon64.exe -c .\sysmonconfig.xml`.

📸 **Screenshot W1-05:** Event Viewer → *Applications and Services Logs → Microsoft → Windows → Sysmon → Operational* showing an Event ID 1 for `whoami.exe` with CommandLine → `screenshots/week-01/W1-05-sysmon-local.png`. *Proves:* Sysmon is running and capturing process creation locally.

---

### Step 18 — Install and enrol the Wazuh Windows agent

**Best method (gives the exact version-matched command):** Dashboard → **Agents management → Summary → Deploy new agent** → choose *Windows MSI 32/64 bits* → Server address `192.168.56.10` → Agent name `SOC-WIN` → copy the command shown.

It will look like this; **use the version the dashboard shows**, which must not be newer than your manager:
```powershell
PS win> Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-<VERSION>-1.msi -OutFile $env:TEMP\wazuh-agent.msi
PS win> msiexec.exe /i $env:TEMP\wazuh-agent.msi /q WAZUH_MANAGER='192.168.56.10' WAZUH_AGENT_NAME='SOC-WIN'
PS win> NET START WazuhSvc
```
Check the manager version with `siem$ /var/ossec/bin/wazuh-control info`.

**Verify on the manager:**
```bash
siem$ sudo /var/ossec/bin/agent_control -l
```
**Expected:** `ID: 001, Name: SOC-WIN, IP: any, Active`. The dashboard shows the agent as **active**.

**Troubleshooting:**
- *Never connected* → `Test-NetConnection 192.168.56.10 -Port 1514` and `-Port 1515`; check `ufw status`; read `C:\Program Files (x86)\ossec-agent\ossec.log` for `ERROR`.
- *Duplicate name* after a reinstall → remove the old agent: `sudo /var/ossec/bin/manage_agents -r <id>`.

📸 **Screenshot W1-06:** Agents page with SOC-WIN **active**, showing OS and version → `screenshots/week-01/W1-06-agent-active.png`. *Proves:* the endpoint has enrolled. (Ingestion is proven in Step 20.)

---

### Step 19 — Forward Sysmon and PowerShell channels to Wazuh

**Why:** by default the Windows agent reads the Security, System and Application logs. Sysmon and PowerShell are separate channels you must add.

Open Notepad **as Administrator** → `C:\Program Files (x86)\ossec-agent\ossec.conf`. Inside the existing `<ossec_config>` element, after the last `<localfile>` block, add:

```xml
  <!-- SOC lab: Sysmon + PowerShell -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
```
(A copy is in [`configs/wazuh/agent-windows-localfile.xml`](../configs/wazuh/agent-windows-localfile.xml).)

```powershell
PS win> Restart-Service WazuhSvc
PS win> Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "Sysmon|PowerShell/Operational" | Select-Object -Last 4
```
**Expected:** lines like `INFO: (1950): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'`.
**Troubleshooting:** agent won't start → XML syntax error; `ossec.log` names the line. Copy `ossec.conf` to `ossec.conf.bak` before every edit.

---

### Step 20 — Prove end-to-end ingestion (the critical step)

**What:** Generate known events and find each one at three points: the endpoint, the manager and the dashboard.
**Why:** this separates a *working* SIEM from an installed one.

**20a. Turn on archives temporarily** (stores every event, not just alerts):
```bash
siem$ sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-w1
siem$ sudo sed -i '0,/<logall_json>no<\/logall_json>/s//<logall_json>yes<\/logall_json>/' /var/ossec/etc/ossec.conf
siem$ grep -n "logall_json" /var/ossec/etc/ossec.conf      # expect yes
siem$ sudo systemctl restart wazuh-manager
```
**Events vs alerts:** Wazuh analyses every event, but only those matching a rule with level ≥ 3 become **alerts** (in `alerts.json` and the dashboard). Many Sysmon events match level-0 base rules, so they are analysed but not alerted. Archives show you the raw event stream, which proves collection.

**20b. Generate test events on SOC-WIN** (write down the time first):
```powershell
PS win> Get-Date -Format o
PS win> net use \\127.0.0.1\IPC$ /user:fakeuser W1WrongPass!    # 4625 failed logon (expected error)
PS win> net user w1test "W1-Temp-Passw0rd!" /add                  # 4720 user created
PS win> net user w1test /delete                                   # 4726 user deleted
PS win> whoami /groups | Out-Null                                 # Sysmon 1
PS win> powershell -NoProfile -Command "Write-Output 'W1-scriptblock-test'"   # 4104
```

**20c. Endpoint proof:**
```powershell
PS win> Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4720,4726; StartTime=(Get-Date).AddMinutes(-10)} | Format-Table TimeCreated, Id -AutoSize
```

**20d. Manager proof:**
```bash
siem$ sudo grep -c 'Microsoft-Windows-Sysmon' /var/ossec/logs/archives/archives.json
siem$ sudo grep 'W1-scriptblock-test' /var/ossec/logs/archives/archives.json | head -c 400; echo
siem$ sudo jq -c 'select(.agent.name=="SOC-WIN" and (.data.win.system.eventID=="4625" or .data.win.system.eventID=="4720" or .data.win.system.eventID=="4726")) | {ts:.timestamp, eid:.data.win.system.eventID, rule:.rule.id, lvl:.rule.level, desc:.rule.description}' /var/ossec/logs/alerts/alerts.json | tail -n 5
```
**Expected:** a non-zero Sysmon count; the script-block text found; alert lines for 4625, 4720 and 4726, each with a rule ID and description. **Write those rule IDs down.** Week 2 builds on them.

**20e. Dashboard proof:** Discover, last 15 minutes:
`agent.name:SOC-WIN and data.win.system.eventID:(4625 or 4720 or 4726)`

> **Field naming:** in the dashboard/indexer, Windows fields are under `data.win.*` (e.g. `data.win.eventdata.targetUserName`). In Wazuh **rule XML** you refer to the same field as `win.eventdata.targetUserName` (without `data.`). Mixing these up is the most common reason a custom rule doesn't fire.

📸 **Screenshot W1-07:** Discover with the 4625/4720/4726 alerts from SOC-WIN, the query visible, and a document expanded showing `data.win.system.eventID` → `screenshots/week-01/W1-07-windows-ingestion.png`. *Proves:* end-to-end ingestion of Windows Security events.
📸 **Screenshot W1-08:** the terminal showing the non-zero Sysmon archive count and the script-block match → `screenshots/week-01/W1-08-sysmon-archives.png`. *Proves:* Sysmon and PowerShell channels reach the manager.

**20f. Turn archives back off** (they use disk quickly):
```bash
siem$ sudo sed -i 's/<logall_json>yes<\/logall_json>/<logall_json>no<\/logall_json>/' /var/ossec/etc/ossec.conf && sudo systemctl restart wazuh-manager
```

**Troubleshooting:**
- 4625 missing on the endpoint → the audit policy didn't apply (Step 16).
- On the endpoint but not the manager → agent problem; check `ossec.log`.
- In `alerts.json` but not the dashboard → indexer/Filebeat path: `sudo filebeat test output` should end with `talk to server... OK`.

---

### Step 21 — Configure Kali and test the attacker path (pair P2)

Shut down SOC-WIN first (`VBoxManage controlvm "SOC-WIN" acpipowerbutton`). Then set up Kali (VM off):
```powershell
PS host> VBoxManage modifyvm "<your Kali VM name>" --name "SOC-KALI"
PS host> VBoxManage modifyvm "SOC-KALI" --memory 2048 --cpus 2 --nic1 hostonly --hostonlyadapter1 "VirtualBox Host-Only Ethernet Adapter" --nic2 nat --cableconnected2 off
PS host> VBoxManage startvm "SOC-KALI"
```
```bash
kali$ ip -br a                       # host-only NIC is usually eth0
kali$ sudo nmcli con add type ethernet ifname eth0 con-name labnet ipv4.method manual ipv4.addresses 192.168.56.30/24 ipv6.method disabled
kali$ sudo nmcli con up labnet
kali$ ip -br a | grep 192.168.56.30
kali$ nc -zv 192.168.56.10 22
kali$ ssh nosuchuser@192.168.56.10   # wrong password twice, then Ctrl+C
```
Then on SOC-SIEM:
```bash
siem$ sudo tail -n 100 /var/ossec/logs/alerts/alerts.json | jq -c 'select(.data.srcip=="192.168.56.30") | {ts:.timestamp, id:.rule.id, desc:.rule.description}'
```
**Expected:** `succeeded!` from `nc`; alerts with `srcip 192.168.56.30`.
`--cableconnected2 off` keeps Kali off the internet unless you deliberately reconnect it.

📸 **Screenshot W1-09:** Discover filtered on `data.srcip:192.168.56.30` → `screenshots/week-01/W1-09-kali-path.png`. *Proves:* attacker-origin activity is visible in the SIEM with the correct source IP.

---

### Step 22 — Final snapshots and lab control script

```powershell
PS host> cd C:\SOC-Lab\soc-home-lab\scripts\windows
PS host> .\Lab-Control.ps1 -Action Stop -All
PS host> VBoxManage snapshot "SOC-SIEM" take "W1-wazuh-verified" --description "Wazuh 4.14 verified ingestion: Linux, Windows Security, Sysmon, PowerShell"
PS host> VBoxManage snapshot "SOC-WIN"  take "W1-wazuh-verified" --description "Sysmon + audit policy + agent 001"
PS host> VBoxManage snapshot "SOC-SIEM" delete "W1-wazuh-installed"
PS host> VBoxManage snapshot "SOC-SIEM" list; VBoxManage snapshot "SOC-WIN" list
```
If PowerShell blocks the script: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

📸 **Screenshot W1-10:** VirtualBox Manager showing the snapshot trees of SOC-SIEM and SOC-WIN → `screenshots/week-01/W1-10-snapshots.png`. *Proves:* recoverable, documented baselines.

---

### Step 23 — (Optional) 30-day alert retention

Dashboard → **Indexer management → Index Management → Index policies → Create policy → JSON editor**, name `soc-lab-retention`:
```json
{
  "policy": {
    "description": "Delete wazuh-alerts indices after 30 days (lab disk control)",
    "default_state": "hot",
    "states": [
      { "name": "hot", "actions": [], "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "30d" } } ] },
      { "name": "delete", "actions": [ { "delete": {} } ], "transitions": [] }
    ],
    "ism_template": [ { "index_patterns": ["wazuh-alerts-*"], "priority": 100 } ]
  }
}
```
It applies to **new** indices. Your exported evidence on the host is unaffected.

---

### Step 24 — Commit Week 1

```powershell
PS host> cd C:\SOC-Lab\soc-home-lab
PS host> Get-FileHash .\evidence\raw\W1\* -Algorithm SHA256 | ForEach-Object { "$($_.Hash)  $($_.Path | Split-Path -Leaf)" } | Add-Content .\evidence\hashes\W1-sha256.txt
PS host> git add screenshots/week-01 evidence/hashes docs guides
PS host> git commit -m "Week 1: SOC infrastructure built and ingestion verified"
```

---

## F. Detection and investigation
There are no attack scenarios this week. The *investigation* is ingestion verification itself: for each test event, record where it appeared (endpoint ✔, manager ✔, dashboard ✔) in `evidence/raw/W1/ingestion-matrix.md`:

| Test event | Endpoint | archives.json | alerts.json | Dashboard | Rule ID |
|---|---|---|---|---|---|
| 4625 fake logon | | | | | |
| 4720 user created | | | | | |
| 4726 user deleted | | | | | |
| Sysmon 1 whoami | | | n/a (level 0) | n/a | |
| 4104 script block | | | | | |
| sshd non-existent user (SOC-SIEM) | | | | | |
| sshd from Kali | | | | | |

## G. Screenshot summary
| ID | File | Proves |
|---|---|---|
| W1-01 | `screenshots/week-01/W1-01-hostonly-network.png` | Isolated, static lab network |
| W1-02 | `W1-02-dashboard-login.png` | SIEM reachable |
| W1-03 | `W1-03-linux-ingestion.png` | Linux auth logs → alerts |
| W1-04 | `W1-04-audit-policy.png` | Windows audit policy |
| W1-05 | `W1-05-sysmon-local.png` | Sysmon capturing locally |
| W1-06 | `W1-06-agent-active.png` | Agent enrolled |
| W1-07 | `W1-07-windows-ingestion.png` | Windows events → SIEM |
| W1-08 | `W1-08-sysmon-archives.png` | Sysmon + PowerShell → manager |
| W1-09 | `W1-09-kali-path.png` | Attacker path visible |
| W1-10 | `W1-10-snapshots.png` | Recoverable baselines |

Before committing any screenshot: crop or blur passwords, your real Windows username, and personal browser tabs.

## H. Deliverables
- `evidence/raw/W1/W1-host-baseline.txt` (git-ignored) + hash in `evidence/hashes/W1-sha256.txt`
- `evidence/raw/W1/ingestion-matrix.md` (copy a sanitised version into `docs/` if you like)
- 10 screenshots above
- Snapshots `W1-base-os`, `W1-wazuh-verified`
- Notes: Wazuh version, the rule IDs observed for 4625/4720/4726/sshd, Sysmon + config hashes, sizing decision (2 vCPU/6 GB/2 GB heap)

## I. Completion criteria (all must pass)
- [ ] `systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard` → 3 × `active`
- [ ] Indexer health `green` or `yellow`, 1 node
- [ ] `agent_control -l` shows SOC-WIN **Active**
- [ ] 4625, 4720 and 4726 from SOC-WIN appear in **alerts.json and the dashboard**, with rule IDs recorded
- [ ] Sysmon events and the script-block test string appear in **archives.json**
- [ ] sshd alerts appear for agent 000 **and** with `srcip 192.168.56.30`
- [ ] Archives turned **off** again
- [ ] `ufw status` shows only lab-subnet ALLOW rules
- [ ] No VM has a bridged adapter; SOC-KALI's NAT cable is disconnected
- [ ] Snapshots exist; all 10 screenshots saved and sanitised
- [ ] Week 1 committed to Git

❌ "Dashboard loads" or "agent is active" **alone** does not pass.

## J. Interview preparation
1. Walk me through how a Windows logon failure becomes an alert in your SIEM.
2. What's the difference between an event and an alert in Wazuh? How did you prove Sysmon data was arriving when no alerts fired?
3. Why host-only networking? What would go wrong with bridged?
4. Why did you enable command-line process auditing and script-block logging? Give an attack each one helps detect.
5. What does Sysmon give you that the Security log doesn't?
6. Your agent shows Active but you see no events. How do you troubleshoot?
7. Why does time synchronisation matter for a SOC?
8. Why did you check the Sysmon binary's signature and hash?
9. Wazuh recommends 8 GB; you ran 6 GB. What trade-offs did you make and how did you check it was stable?
10. If a log source stopped sending, how would your SOC notice? (Hint: Week 2 adds a "silent agent" check.)
