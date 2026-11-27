# Week 4 — Endpoint Security and Suspicious Execution

[← Week 3](Week-03-Authentication-Investigation.md) · [README](../README.md) · Next: [Week 5 →](Week-05-Network-Investigation.md)

## A. Purpose
Most intrusions end up on an endpoint: a script runs, a payload is downloaded, persistence is planted, the attacker looks around. EDR products (Defender for Endpoint, CrowdStrike, SentinelOne, all named in SA adverts) are built on exactly the telemetry you collect with Sysmon. This week you simulate a realistic *post-exploitation chain*, rebuild the **process tree**, hunt for persistence, write endpoint detections (in Wazuh **and** Sigma → KQL/SPL), clean up, verify, and write **INV-02**.

## B. Learning objectives
- Reconstruct parent-child process trees using Sysmon `ProcessGuid`/`ParentProcessGuid`.
- Decode and analyse `-EncodedCommand` PowerShell using 4104 script-block logs.
- Correlate process (Sysmon 1), network (3), file (11) and registry (13) events into one story.
- Detect scheduled-task and Run-key persistence (T1053.005, T1547.001) and masquerading (T1036.005).
- Configure and use File Integrity Monitoring (FIM).
- Hunt proactively with hypotheses, not only alerts.
- Convert a Sigma rule to KQL (Defender Advanced Hunting schema) and SPL.
- Verify eradication with Autoruns before/after comparison.

## C. Prerequisites
Weeks 1–3 complete. Sysmon is reporting (Week 1 Step 20). Snapshot `W1-wazuh-verified` exists.

## D. Machines and resources
| Part | Machines | RAM | Network |
|---|---|---|---|
| All simulation and investigation | **P1** SOC-SIEM + SOC-WIN | 10 GB | host-only; NAT off (Autoruns download needs NAT briefly in Step 2) |
| Sigma conversion, KQL, report | P4 host | 0 | internet |

Software: Sysmon (installed), Sysinternals **Autoruns** (free), Python 3 on SOC-SIEM (built in), sigma-cli on the host.

---

## E. Step-by-step implementation

### Step 1 — Configure File Integrity Monitoring on SOC-WIN
Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` (back it up first). Inside the existing `<syscheck>` block add:
```xml
    <directories realtime="yes" check_all="yes" report_changes="no">C:\Users\Public</directories>
    <directories realtime="yes" check_all="yes">C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp</directories>
```
```powershell
PS win> Restart-Service WazuhSvc
PS win> Select-String "C:\\Users\\Public" "C:\Program Files (x86)\ossec-agent\ossec.log" | Select-Object -Last 3
```
**Why:** attackers often stage tools in world-writable folders such as `C:\Users\Public`. `realtime` gives near-immediate alerts instead of waiting for the periodic scan.
**Expected:** a log line saying real-time monitoring started for the directory.

### Step 2 — Baseline persistence with Autoruns (before simulation)
Connect SOC-WIN NAT briefly:
```powershell
PS win> New-Item -ItemType Directory -Force C:\Tools\Autoruns | Out-Null; cd C:\Tools\Autoruns
PS win> Invoke-WebRequest https://download.sysinternals.com/files/Autoruns.zip -OutFile Autoruns.zip; Expand-Archive Autoruns.zip . -Force
PS win> Get-AuthenticodeSignature .\autorunsc64.exe | Select-Object Status
PS win> .\autorunsc64.exe -accepteula -a * -c -h -s -nobanner > C:\SOC-Lab-Evidence\W4-autoruns-before.csv
```
Disconnect NAT. (Create `C:\SOC-Lab-Evidence` first.) `-a *` = all autostart locations; `-c` CSV; `-h` hashes; `-s` signature verification.

### Step 3 — Verify Sysmon rule group names, then deploy Week 4 detections
Wazuh's Sysmon rule groups vary slightly between versions. Confirm them:
```bash
siem$ grep -rhoE 'sysmon_event_?[0-9]+' /var/ossec/ruleset/rules/ | sort -u
siem$ grep -rn 'id="554"' -A4 /var/ossec/ruleset/rules/0015-ossec_rules.xml
```
Open [`detections/wazuh/soc-lab-w4.xml`](../detections/wazuh/soc-lab-w4.xml). If your groups for events 1 and 13 aren't `sysmon_event1` / `sysmon_event_13`, edit the `<if_group>` lines to match. Deploy with the Week 2 workflow.

| Rule | ID | Logic | ATT&CK |
|---|---|---|---|
| DET-008 | 100020 | Sysmon 1: `powershell.exe`/`pwsh.exe` with `-enc`/`-EncodedCommand`/`-e ` | T1059.001, T1027 |
| DET-009 | 100021 | Sysmon 1: `schtasks.exe` with `/create` | T1053.005 |
| DET-010 | 100022 | Sysmon 13: value set under `\CurrentVersion\Run` or `RunOnce` | T1547.001 |
| DET-011 | 100023 | FIM file added in `C:\Users\Public` with an executable/script extension | T1105, T1036.005 |
| DET-S1 (stretch) | 100024/100025 | ≥ 4 discovery commands from the same parent within 60 s | T1033, T1082, T1087.001, T1016 |

### Step 4 — Prepare the download server on SOC-SIEM (simulated C2 / staging)
```bash
siem$ mkdir -p ~/w4www && cd ~/w4www && echo "INV-02 benign test payload $(date -Is)" > update.txt
siem$ sudo ufw allow from 192.168.56.20 to any port 8080 proto tcp
siem$ python3 -m http.server 8080 --bind 192.168.56.10
```
Leave it running in this SSH session. **Why here?** You can't run a third VM; SOC-SIEM stands in for an attacker staging server. Record this as a limitation.

### Step 5 — Run the simulation chain (SOC-WIN)
Copy [`scripts/windows/Simulate-EndpointActivity.ps1`](../scripts/windows/Simulate-EndpointActivity.ps1) to SOC-WIN, **read it**, then in an **Administrator** PowerShell:
```powershell
PS win> Set-ExecutionPolicy -Scope Process Bypass -Force
PS win> .\Simulate-EndpointActivity.ps1 -StagingServer 192.168.56.10:8080 -Stage All | Tee-Object C:\SOC-Lab-Evidence\W4-simulation-log.txt
```
Stages (each prints a UTC timestamp for your timeline):
1. `cmd.exe` launches `powershell -NoP -W Hidden -Enc <base64>`, and the decoded script downloads `update.txt` to `%TEMP%` (Sysmon 1, 3, 11; 4104).
2. Discovery burst: `whoami /all`, `net user`, `net localgroup administrators`, `ipconfig /all`, `systeminfo` (Sysmon 1 ×5).
3. Masquerading drop: copies `notepad.exe` to `C:\Users\Public\updater.exe` (FIM + Sysmon 11).
4. Persistence: scheduled task `\OneDriveUpdateCheck` running `C:\Users\Public\updater.exe` at logon (Sysmon 1 schtasks, 4698).
5. Persistence: HKCU Run value `WindowsUpdater` → `C:\Users\Public\updater.exe` (Sysmon 13).

Nothing malicious runs. The "payload" is a text file and a renamed copy of Notepad.

**If Microsoft Defender blocks a stage:** that is itself a finding (prevention worked). Screenshot it, record it in the report, and **talk to me before adding any exclusion**. Never turn off Defender to make a test "work".

Stop the web server afterwards (Ctrl+C) and remove the firewall rule: `sudo ufw delete allow from 192.168.56.20 to any port 8080 proto tcp`.

### Step 6 — Detection and triage
Discover, time range = simulation window:
```text
agent.name:SOC-WIN and rule.id:(100020 or 100021 or 100022 or 100023 or 100025)
```
**Expected:** all four core detections fire (plus 100025 if you deployed the stretch rule).

**If one of your rules does not fire:** find the event and see which rule *did* match (`agent.name:SOC-WIN and data.win.eventdata.image:*schtasks.exe`, then read `rule.id`). A built-in Sysmon child rule may be matching first. Chain your rule under that rule with `<if_sid>THAT_ID</if_sid>` (keep the `<field>` conditions), redeploy, and re-run only that stage. Record this in the DET doc: it is a real detection-engineering lesson. Triage the **first** alert (DET-008) with the alert triage template, as if you didn't know the rest yet.

📸 **Screenshot W4-01:** all Week 4 detections firing in time order → `screenshots/week-04/W4-01-detections-fired.png`.

### Step 7 — Rebuild the process tree
Start from the DET-008 alert. In its document, copy `data.win.eventdata.processGuid` and `parentProcessGuid`. Then:
```text
data.win.eventdata.processGuid:"{<GUID-of-powershell>}" or data.win.eventdata.parentProcessGuid:"{<GUID-of-powershell>}"
```
Not every Sysmon event becomes an alert (many base rules are level 0), so **query the endpoint directly** for the full picture:
```powershell
PS win> $start = (Get-Date).AddMinutes(-30)
PS win> Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,11,13; StartTime=$start} |
          ForEach-Object { $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' };
          [pscustomobject]@{Time=$_.TimeCreated.ToString('o'); Id=$_.Id; Image=$d.Image; Parent=$d.ParentImage; Cmd=$d.CommandLine; Dest="$($d.DestinationIp):$($d.DestinationPort)"; Target="$($d.TargetFilename)$($d.TargetObject)"; Guid=$d.ProcessGuid; PGuid=$d.ParentProcessGuid} } |
          Export-Csv C:\SOC-Lab-Evidence\W4-sysmon-extract.csv -NoTypeInformation
PS win> wevtutil epl Microsoft-Windows-Sysmon/Operational C:\SOC-Lab-Evidence\W4-sysmon.evtx
PS win> wevtutil epl Security C:\SOC-Lab-Evidence\W4-security.evtx
PS win> wevtutil epl Microsoft-Windows-PowerShell/Operational C:\SOC-Lab-Evidence\W4-powershell.evtx
```
Draw the tree in `investigations/INV-02-endpoint-execution/process-tree.md` as Mermaid:
```mermaid
flowchart TD
    A["explorer.exe"] --> B["powershell.exe (admin console)"]
    B --> C["cmd.exe /c powershell -NoP -W Hidden -Enc ..."]
    C --> D["powershell.exe -Enc ... (DET-008)"]
    D --> E["Sysmon 3: 192.168.56.10:8080"]
    D --> F["Sysmon 11: %TEMP%\\update.txt"]
    B --> G["schtasks.exe /create ... (DET-009)"]
    B --> H["reg / Set-ItemProperty Run key (DET-010)"]
```
(Replace with what **your** evidence shows: the GUIDs prove each edge.)

📸 **Screenshot W4-02:** the CSV or Discover view showing a `ProcessGuid` → `ParentProcessGuid` link → `screenshots/week-04/W4-02-process-guid-link.png`.

### Step 8 — Decode the encoded command
1. From DET-008, copy the base64 after `-Enc`. Decode on the host:
```powershell
PS host> [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<base64>'))
```
(PowerShell `-EncodedCommand` is **UTF-16LE** base64, not UTF-8. That's a classic interview question.)
2. Confirm with **4104**: `data.win.system.eventID:4104 and agent.name:SOC-WIN`. The script-block text shows the decoded code that actually ran.

📸 **Screenshot W4-03:** the 4104 event showing the decoded `Invoke-WebRequest` → `screenshots/week-04/W4-03-scriptblock-decoded.png`. *Proves:* obfuscation defeated by logging.

### Step 9 — Persistence and masquerading analysis
- **Scheduled task:** find 4698 (`data.win.system.eventID:4698`) → read `taskContent` XML: trigger, action, run-as. On the endpoint: `schtasks /query /tn "\OneDriveUpdateCheck" /v /fo list`.
- **Run key:** Sysmon 13 `targetObject` and `details`.
- **Masquerading:** compare hashes:
```powershell
PS win> Get-FileHash C:\Users\Public\updater.exe, C:\Windows\System32\notepad.exe -Algorithm SHA256
PS win> Get-AuthenticodeSignature C:\Users\Public\updater.exe | Select-Object Status, SignerCertificate
```
Identical hashes plus a Microsoft signature mean a **renamed legitimate binary** (T1036.005). The signature alone doesn't make a file safe in an unexpected location.

📸 **Screenshot W4-04:** FIM alert (DET-011) + hash comparison → `screenshots/week-04/W4-04-fim-masquerade.png`.

### Step 10 — Hypothesis-driven endpoint hunting
Write three hypotheses in `investigations/INV-02-endpoint-execution/hunts.md` and run them **without relying on your rules**:

| # | Hypothesis | Query |
|---|---|---|
| H1 | Office/cmd/script hosts spawning PowerShell is rare here | `data.win.system.eventID:1 and data.win.eventdata.image:*powershell.exe and data.win.eventdata.parentImage:(*cmd.exe or *wscript.exe or *mshta.exe)` (alerts only; also run on the endpoint CSV) |
| H2 | PowerShell rarely makes network connections | Endpoint: filter the CSV for `Id=3` and `Image` like `*powershell.exe` |
| H3 | Nothing legitimate runs from `C:\Users\Public` | `data.win.eventdata.image:C\:\\Users\\Public\\*` + `Get-ScheduledTask` actions referencing `Public` |

For each: result, count, conclusion, and whether it should become a rule.

### Step 11 — Sigma → KQL and SPL (host)
Read [`detections/sigma/det-008-powershell-encoded.yml`](../detections/sigma/det-008-powershell-encoded.yml).
```powershell
PS host> python -m sigma plugin install kusto
PS host> python -m sigma plugin install splunk
PS host> python -m sigma list targets
PS host> python -m sigma list pipelines
PS host> python -m sigma check .\detections\sigma\det-008-powershell-encoded.yml
PS host> python -m sigma convert -t kusto -p microsoft_xdr .\detections\sigma\det-008-powershell-encoded.yml | Tee-Object .\detections\kql\DET-008-mde.kql
PS host> python -m sigma convert -t splunk -p splunk_windows .\detections\sigma\det-008-powershell-encoded.yml | Tee-Object .\detections\kql\DET-008.spl
```
If a target or pipeline name differs in your sigma-cli version, use the names `list targets` / `list pipelines` show.
**Interpretation:** the KQL output targets Defender's `DeviceProcessEvents` table. You can't run it against a real Defender tenant here, but you **can** explain each line and map it to your Sysmon fields (`Image` ↔ `FolderPath`, `CommandLine` ↔ `ProcessCommandLine`, `ParentImage` ↔ `InitiatingProcessFolderPath`). Write that mapping in `detections/docs/DET-008.md`.

### Step 12 — Response, eradication and verification
```powershell
PS win> .\Simulate-EndpointActivity.ps1 -Stage Cleanup
PS win> Get-ScheduledTask -TaskName OneDriveUpdateCheck -ErrorAction SilentlyContinue      # expect nothing
PS win> Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run | Select-Object WindowsUpdater   # expect empty
PS win> Test-Path C:\Users\Public\updater.exe                                              # expect False
PS win> C:\Tools\Autoruns\autorunsc64.exe -accepteula -a * -c -h -s -nobanner > C:\SOC-Lab-Evidence\W4-autoruns-after.csv
PS win> Compare-Object (Import-Csv C:\SOC-Lab-Evidence\W4-autoruns-before.csv) (Import-Csv C:\SOC-Lab-Evidence\W4-autoruns-after.csv) -Property 'Entry','Image Path' | Format-Table
```
**Expected:** no differences (or only differences you can explain, e.g. Windows Update). Before cleanup, an equivalent after-simulation snapshot would show the two persistence entries. Run the comparison *before* cleanup too if you want that evidence.

📸 **Screenshot W4-05:** the empty or explained Autoruns comparison after cleanup → `screenshots/week-04/W4-05-eradication-verified.png`.

### Step 13 — Export, hash, report
Copy `C:\SOC-Lab-Evidence\W4-*` to the host (shared clipboard, a VirtualBox shared folder set **read-only from the VM side**, or `scp` to SOC-SIEM then to the host). Export SIEM alerts with `export_alerts.sh INV-02 <start> <end> 'SOC-WIN'`. Hash everything into `evidence/hashes/INV-02-sha256.txt`. Generate the timeline with `timeline.py`, then write `investigations/INV-02-endpoint-execution/report.md`.

---

## F. Detection and investigation summary
| Activity | Logs | Key events | SIEM query | Correlation key |
|---|---|---|---|---|
| Encoded PowerShell | Sysmon, PowerShell/Operational, Security | Sysmon 1, 4104, 4688 | `rule.id:100020` | ProcessGuid |
| Download | Sysmon | 3, 11 | endpoint CSV | ProcessGuid + time |
| Discovery | Sysmon | 1 ×5 | `rule.id:100025` | ParentProcessGuid |
| Dropped binary | FIM, Sysmon | syscheck added, 11 | `rule.id:100023` | file path + hash |
| Scheduled task | Sysmon, Security | 1 (schtasks), 4698 | `rule.id:100021` | task name |
| Run key | Sysmon | 13 | `rule.id:100022` | registry path |

**False positives to evaluate:** management agents (SCCM/Intune) using encoded PowerShell; software installers creating Run keys (OneDrive, Teams); legitimate admin scheduled tasks. For each rule, write the tuning approach (exclude by signed parent path + hash, never by name alone).

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W4-01 | `screenshots/week-04/W4-01-detections-fired.png` | Detections fire |
| W4-02 | `W4-02-process-guid-link.png` | Process lineage |
| W4-03 | `W4-03-scriptblock-decoded.png` | Deobfuscation via logging |
| W4-04 | `W4-04-fim-masquerade.png` | FIM + masquerade analysis |
| W4-05 | `W4-05-eradication-verified.png` | Eradication verified |

## H. Deliverables
- `investigations/INV-02-endpoint-execution/`: `triage.md`, `process-tree.md`, `hunts.md`, `timeline.md`, `report.md`
- `detections/wazuh/soc-lab-w4.xml`; `detections/docs/DET-008..011.md` (with Sysmon ↔ Defender field mapping in DET-008)
- `detections/sigma/det-008-powershell-encoded.yml` + generated `detections/kql/DET-008-mde.kql` and `DET-008.spl`
- Evidence: EVTX exports, Sysmon CSV, Autoruns before/after, hashes
- Screenshots W4-01…05

## I. Completion criteria
- [ ] DET-008…011 each fired live during the simulation
- [ ] Process tree built from GUIDs (not guessed), with ≥ 4 linked nodes
- [ ] Encoded command decoded **and** confirmed via 4104
- [ ] Masquerade proven by hash comparison
- [ ] 3 hunts documented with results and conclusions
- [ ] Sigma rule passes `sigma check`; KQL + SPL generated and the field mapping explained
- [ ] Autoruns comparison shows persistence removed
- [ ] INV-02 complete; all [FACT]s cite evidence

## J. Interview preparation
1. What does Sysmon Event ID 1 contain that 4688 doesn't (or vice versa)?
2. How do you prove which process launched which, when PIDs get reused?
3. Why is `-EncodedCommand` suspicious, and how do you decode it? Which encoding?
4. Name three Windows persistence mechanisms and where you'd find evidence of each.
5. A signed Microsoft binary is running from `C:\Users\Public`. Is it safe? Why or why not?
6. What is FIM good and bad at?
7. How would you tune DET-010 for OneDrive's legitimate Run key without creating a blind spot?
8. Walk me through hypothesis-driven hunting with one of your hunts.
9. Translate your Sysmon process-creation rule into Defender's `DeviceProcessEvents` table.
10. How did you verify eradication instead of assuming it?
