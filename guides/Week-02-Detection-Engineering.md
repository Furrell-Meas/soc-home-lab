# Week 2 — Security Monitoring and Detection Engineering

[← Week 1](Week-01-Setup.md) · [README](../README.md) · Next: [Week 3 →](Week-03-Authentication-Investigation.md)

## A. Purpose
L1 analysts spend their day reading alerts, and the good ones understand **why** an alert fired and whether it should have. This week you learn to navigate the SIEM, read Windows, Sysmon and Linux events properly, and write your first custom detections as version-controlled code, each with a test, a false-positive analysis and an ATT&CK mapping. You also take your first steps in **KQL**, the query language most SA SOC adverts ask for.

## B. Learning objectives
- Navigate Wazuh Discover with DQL; build and save hunting queries.
- Recognise key Windows Security event IDs and Sysmon event IDs and what fields matter.
- Read Linux auth logs and journald.
- Explain Wazuh's pipeline: **pre-decoding → decoding → rule matching (parent → child)**.
- Write custom rules with `if_sid`, `field`, `srcip`, `frequency`/`timeframe`, `mitre`; test with `wazuh-logtest` and live events.
- Assign alert severity deliberately and document false positives.
- Triage an alert using a standard template.
- Write basic KQL (`where`, `project`, `summarize`, `bin`, `extend`) on a free ADX cluster.
- Write a Sigma rule and validate it.

## C. Prerequisites
- Week 1 completion checklist passed; you have the rule IDs you recorded for 4625/4720/4726 and sshd.
- A Microsoft account (free) for the ADX help/free cluster.

## D. Machines and resources
| Part | Machines | RAM | Network |
|---|---|---|---|
| 1–3 (navigation, Windows events), 6 (DET-002) | **P1** SOC-SIEM + SOC-WIN | 10 GB | host-only; NAT off |
| 4–5, 7–8 (Linux rules, DET-001 via agent stop) | P1 (DET-001 needs SOC-WIN) / **P3** for Linux rules | 6–10 GB | host-only |
| 9 (vuln/SCA) | P1 with SOC-SIEM NAT **connected** (vulnerability feed download) | 10 GB | NAT on SOC-SIEM only |
| 10–11 (KQL, Sigma) | **P4** host only (browser + Python) | 0 | internet |

---

## E. Step-by-step implementation

### Part 1 — Navigate the SIEM like an analyst

**1.1 Discover and DQL.** Dashboard → *Discover* (or *Threat Hunting → Events*). Practise these queries and save each as a saved search named `W2-<n>`:

| # | Goal | DQL |
|---|---|---|
| 1 | All alerts from SOC-WIN | `agent.name:SOC-WIN` |
| 2 | High-severity only | `rule.level >= 10` |
| 3 | Failed Windows logons | `data.win.system.eventID:4625` |
| 4 | Logon type 3 failures (network) | `data.win.system.eventID:4625 and data.win.eventdata.logonType:3` |
| 5 | SSH events from Kali | `rule.groups:sshd and data.srcip:192.168.56.30` |
| 6 | Anything mapped to ATT&CK credential access | `rule.mitre.tactic:"Credential Access"` |
| 7 | Exclude noise from the manager | `not agent.id:000` |

DQL tips: `and`/`or`/`not` are lower-case; quote values with spaces; `field:*` = field exists; use the time picker, not timestamps in the query.

**1.2 Add useful columns:** in Discover, add `rule.id`, `rule.level`, `rule.description`, `agent.name`, `data.win.eventdata.targetUserName`, `data.srcip`. Save as `W2-analyst-view`.

📸 **Screenshot W2-01:** Discover with the analyst-view columns and query #3 → `screenshots/week-02/W2-01-discover-analyst-view.png`. *Proves:* you can build an efficient triage view.

**1.3 MITRE ATT&CK module.** Dashboard → *MITRE ATT&CK*. Note which techniques already appear from Week 1 tests. These are mappings from Wazuh's **built-in** rules, not detections you wrote.

### Part 2 — Windows and Sysmon events you must know

| Event | Log | Meaning | Key fields (dashboard prefix `data.win.eventdata.`) |
|---|---|---|---|
| 4624 | Security | Successful logon | `targetUserName`, `logonType`, `ipAddress`, `workstationName` |
| 4625 | Security | Failed logon | as above + `status`, `subStatus` (0xC000006A = bad password, 0xC0000064 = no such user) |
| 4634/4647 | Security | Logoff | `targetLogonId` |
| 4672 | Security | Special privileges assigned (admin logon) | `subjectUserName` |
| 4688 | Security | Process created (with command line, enabled W1) | `newProcessName`, `commandLine`, `parentProcessName` |
| 4720 / 4726 | Security | User created / deleted | `targetUserName`, `subjectUserName` |
| 4732 | Security | Member added to a local group | `targetUserName` (= group), `memberSid` |
| 4740 | Security | Account locked out | `targetUserName`, `targetDomainName` (= caller computer) |
| 4698 | Security | Scheduled task created | `taskName`, `taskContent` |
| 1102 | Security | Audit log cleared | `subjectUserName` |
| 7045 | System | Service installed | `serviceName`, `imagePath` |
| 4104 | PowerShell/Operational | Script block | `scriptBlockText` |
| Sysmon 1 | Sysmon | Process create | `image`, `commandLine`, `parentImage`, `parentCommandLine`, `hashes`, `user` |
| Sysmon 3 | Sysmon | Network connection | `image`, `destinationIp`, `destinationPort` |
| Sysmon 11 | Sysmon | File create | `targetFilename`, `image` |
| Sysmon 13 | Sysmon | Registry value set | `targetObject`, `details` |
| Sysmon 22 | Sysmon | DNS query | `queryName`, `image` |

**Logon types:** 2 interactive, 3 network (SMB), 4 batch, 5 service, 7 unlock, 10 RemoteInteractive (RDP), 11 cached.

**Exercise 2.1:** on SOC-WIN, lock the screen and unlock with a wrong password once, then the right one. Find the 4625 (type 7?) and the 4624 in Discover. Record `logonType`, `status`, `subStatus` in your notes and explain each.

### Part 3 — Linux logs

```bash
siem$ sudo grep -E "sshd\[[0-9]+\]: (Failed|Accepted|Invalid)" /var/log/auth.log | tail -n 10
siem$ sudo journalctl -u ssh --since "1 hour ago" --no-pager | tail -n 20
siem$ sudo grep -E "sudo: .*COMMAND=" /var/log/auth.log | tail -n 5
siem$ last -n 10; lastb -n 10 2>/dev/null || sudo lastb -n 10
```
**Know these lines:** `Failed password for <user> from <ip> port <p> ssh2`, `Failed password for invalid user <user>`, `Accepted password|publickey for <user>`, `pam_unix(sudo:auth): authentication failure`, `useradd[pid]: new user: name=...`.

### Part 4 — How Wazuh turns logs into alerts

```text
raw log → pre-decoding (timestamp, hostname, program_name)
        → decoder (extracts srcip, srcuser, win.* fields ...)
        → rules: a parent rule matches first (e.g. 5700 "sshd messages grouped")
                 then its children are tested (e.g. 5760 "authentication failed")
                 the deepest matching child wins → alert if level ≥ 3
```
Explore:
```bash
siem$ ls /var/ossec/ruleset/rules/ | head -n 30
siem$ sudo grep -n 'id="5715"' -A8 /var/ossec/ruleset/rules/0095-sshd_rules.xml
siem$ sudo grep -n 'id="5760"' -A8 /var/ossec/ruleset/rules/0095-sshd_rules.xml
siem$ sudo grep -n 'id="504"'  -A6 /var/ossec/ruleset/rules/0015-ossec_rules.xml
siem$ sudo grep -rn 'id="5902"' -A6 /var/ossec/ruleset/rules/
```
(If a file name differs in your version, `sudo grep -rln 'id="5715"' /var/ossec/ruleset/rules/` finds it.)

**Rules of the road for custom rules:**
1. Custom rule IDs **100000–120000**. Never edit `/var/ossec/ruleset/rules/`, because upgrades overwrite it.
2. Put custom rules in their own files in `/var/ossec/etc/rules/` (we use one file per week: `soc-lab-w2.xml`, ...). Keep the master copy in Git under `detections/wazuh/`.
3. **Chain off the specific built-in rule that already matches your event** (`<if_sid>`). If you attach to a generic parent instead, a built-in sibling may match first and your rule never runs.
4. In rule XML, Windows fields are `win.eventdata.X`; in the dashboard they're `data.win.eventdata.X`.
5. Test every change: `wazuh-analysisd -t` (syntax), then `wazuh-logtest` (logic, Linux), then live re-simulation (Windows).

**Deploy workflow (use for every rule file this programme):**
```powershell
PS host> scp C:\SOC-Lab\soc-home-lab\detections\wazuh\soc-lab-w2.xml socadmin@192.168.56.10:/tmp/
```
```bash
siem$ sudo install -o wazuh -g wazuh -m 660 /tmp/soc-lab-w2.xml /var/ossec/etc/rules/soc-lab-w2.xml
siem$ sudo /var/ossec/bin/wazuh-analysisd -t && echo "CONFIG OK"
siem$ sudo systemctl restart wazuh-manager
```
`wazuh-analysisd -t` validates all rules and decoders without restarting. **If it prints an error, do not restart.** A broken rule file stops analysis.

### Part 5 — DET-003 and DET-004 (Linux) with `wazuh-logtest`

Open [`detections/wazuh/soc-lab-w2.xml`](../detections/wazuh/soc-lab-w2.xml) and read DET-003 and DET-004.

**DET-003 — SSH login from a non-administrative source.** In this lab only the host (`192.168.56.1`) is an authorised admin workstation. Any successful SSH login from another source deserves attention (T1021.004, T1078).

**DET-004 — New local Linux user created** (T1136.001). Raises the built-in rule's level and adds ATT&CK context.

Deploy (Part 4 workflow), then test:
```bash
siem$ sudo /var/ossec/bin/wazuh-logtest
```
Paste each line, pressing Enter after each:
```text
Nov 27 10:15:01 soc-siem sshd[2101]: Accepted password for jdoe from 192.168.56.30 port 51515 ssh2
Nov 27 10:16:01 soc-siem sshd[2102]: Accepted publickey for socadmin from 192.168.56.1 port 51516 ssh2: ED25519 SHA256:abc
Nov 27 10:17:01 soc-siem useradd[2203]: new user: name=w2test, UID=1002, GID=1002, home=/home/w2test, shell=/bin/bash, from=/dev/pts/0
```
**Expected:** line 1 → `id: '100003'`, level 10; line 2 → `id: '5715'` (your rule must **not** fire for the admin host. That is your false-positive control); line 3 → `id: '100004'`.

📸 **Screenshot W2-02:** `wazuh-logtest` output showing Phase 3 with rule `100003` for the Kali line and `5715` for the host line → `screenshots/week-02/W2-02-logtest-det003.png`. *Proves:* rule logic is tested, including a negative test.

**Live test:** from Kali (pair P2), log in as `socadmin`: `kali$ ssh socadmin@192.168.56.10` (then exit), and on the SIEM create and delete a user: `siem$ sudo useradd -m w2test && sudo userdel -r w2test`. Find alerts `rule.id:(100003 or 100004)` in Discover.

### Part 6 — DET-002: user added to local Administrators (Windows, pair P1)

1. **Simulate** and record the time:
```powershell
PS win> net user w2admin "W2-Temp-Passw0rd!" /add
PS win> net localgroup Administrators w2admin /add
```
2. **Find the built-in rule** that fired for 4732: Discover → `agent.name:SOC-WIN and data.win.system.eventID:4732` → note `rule.id` (write it down as `RULE_4732`).
3. Edit `soc-lab-w2.xml`: replace `RULE_4732_PLACEHOLDER` with that number **and remove the `<!--` / `-->` lines around the DET-002 group** (it ships commented out so the file validates before you know the ID). Deploy, and run `wazuh-analysisd -t`.
4. **Re-simulate:**
```powershell
PS win> net localgroup Administrators w2admin /delete
PS win> net localgroup Administrators w2admin /add
PS win> net localgroup Administrators w2admin /delete; net user w2admin /delete
```
5. **Expected:** an alert with `rule.id:100002`, level 12, with a description naming the group and the actor.

📸 **Screenshot W2-03:** alert 100002 expanded, showing `data.win.eventdata.targetUserName: Administrators`, `subjectUserName`, `rule.mitre.id: T1098` → `screenshots/week-02/W2-03-det002-live.png`.

### Part 7 — DET-001: detect a silent log source

**Why:** an attacker who stops the agent blinds the SOC. "No alerts" can mean "no attack" or "no telemetry", and you need to tell them apart.

DET-001 chains off built-in rule **504** (agent disconnected) and raises it to level 10. Test (pair P1):
```powershell
PS win> Stop-Service WazuhSvc; Start-Sleep 120; Start-Service WazuhSvc
```
The manager declares an agent disconnected after its keep-alive timeout, which can take a few minutes. **Expected:** alert `100001` for SOC-WIN, then rule 503 (agent started) when it returns.

📸 **Screenshot W2-04:** alerts 100001 and 503 for SOC-WIN in time order → `screenshots/week-02/W2-04-det001-silent-agent.png`.

### Part 8 — Severity and false-positive analysis

Use this lab severity scale for every custom rule:

| Wazuh level | Lab severity | Meaning | Analyst SLA (lab) |
|---|---|---|---|
| 3–6 | Low | Informational / context | Review daily |
| 7–9 | Medium | Suspicious, needs triage | 4 h |
| 10–12 | High | Likely malicious or high-impact change | 1 h |
| 13–15 | Critical | Confirmed attack pattern / compromise indicator | Immediate |

For each of DET-001..004, fill in the [Detection Rule template](../templates/detection-rule-template.md) as `detections/docs/DET-00X.md`. The **false-positive** section must list at least two realistic benign causes and how you'd tune them. Examples:
- DET-003: a new admin workstation, or a jump host IP change → maintain an allow-list (CDB list in Week 6).
- DET-002: an IT technician deliberately adding a support account → check for a change ticket; tune by excluding a named provisioning account.

**Triage practice:** pick three alerts this week (one from 100002, one from 100003, one built-in) and complete the [Alert Triage template](../templates/alert-triage-template.md) as `investigations/triage/TRI-00X.md`.

### Part 9 — Vulnerability detection and SCA (short exercise)

Connect SOC-SIEM's NAT cable (it needs the vulnerability feed), then wait ~30 minutes after agent start.
1. Dashboard → *Vulnerability Detection* → filter `agent.name: SOC-WIN`. Export or screenshot the top 10 by severity.
2. Prioritise 3 using: CVSS, whether an exploit is known to be used in the wild (check the CISA KEV catalogue on the web), and exposure (is the service reachable?).
3. Dashboard → *Configuration Assessment (SCA)* → SOC-WIN → pick 3 failed CIS checks and explain the risk and the fix.
4. Write `docs/vulnerability-triage-W2.md` (one page). **Do not** remediate the lab VM if it would break later exercises; recommend instead.
5. Disconnect the NAT cable again.

📸 **Screenshot W2-05:** vulnerability list for SOC-WIN sorted by severity → `screenshots/week-02/W2-05-vuln-detection.png`.

### Part 10 — KQL basics (host only, P4)

**Be accurate in interviews:** this is KQL practice on Azure Data Explorer. It is *not* Microsoft Sentinel. The language is the same, but Sentinel's tables, connectors, analytics rules and incidents are not.

1. Open `https://dataexplorer.azure.com/clusters/help/databases/Samples` and sign in with your Microsoft account (free, no subscription).
2. Run and annotate (comment each line with `//` explaining what it does):
```kql
StormEvents
| where StartTime between (datetime(2007-01-01) .. datetime(2007-02-01))
| where EventType has "Wind"
| summarize Events = count(), Damage = sum(DamageProperty) by State
| top 5 by Events desc
```
```kql
StormEvents
| summarize Count = count() by bin(StartTime, 7d), EventType
| where EventType in ("Flood", "Tornado")
| render timechart
```
3. Create your **free personal cluster**: `https://dataexplorer.azure.com/freecluster` → *Create cluster* → database `soclab`.
4. Export one hour of Week 2 alerts (sanitised) and ingest them:
```bash
siem$ sudo jq -c '{timestamp, agent:{name:.agent.name}, rule:{id:.rule.id, level:.rule.level, description:.rule.description, groups:.rule.groups, mitre:.rule.mitre}, data:{srcip:.data.srcip, srcuser:.data.srcuser, win:{system:{eventID:.data.win.system.eventID}, eventdata:{targetUserName:.data.win.eventdata.targetUserName, logonType:.data.win.eventdata.logonType, ipAddress:.data.win.eventdata.ipAddress}}}}' /var/ossec/logs/alerts/alerts.json > /tmp/w2-alerts.jsonl
siem$ wc -l /tmp/w2-alerts.jsonl
```
```powershell
PS host> scp socadmin@192.168.56.10:/tmp/w2-alerts.jsonl C:\SOC-Lab\soc-home-lab\evidence\raw\W2\
PS host> Get-FileHash C:\SOC-Lab\soc-home-lab\evidence\raw\W2\w2-alerts.jsonl -Algorithm SHA256
```
The `jq` projection keeps only the fields we need and drops `full_log`, which reduces personal data. ADX web UI → *Get data* → *Local file* → table `WazuhAlerts` (new) → format **JSON** → finish.
5. Run:
```kql
WazuhAlerts
| extend RuleId = tostring(rule.id), Level = toint(rule.level), Agent = tostring(agent.name)
| summarize Alerts = count(), MaxLevel = max(Level) by RuleId, tostring(rule.description)
| order by Alerts desc
```
```kql
WazuhAlerts
| where tostring(data.win.system.eventID) == "4625"
| summarize Failures = count() by User = tostring(data.win.eventdata.targetUserName), bin(todatetime(timestamp), 5m)
```
6. Save queries in [`detections/kql/W2-basics.kql`](../detections/kql/W2-basics.kql) (add your own below the samples).

📸 **Screenshot W2-06:** your KQL query on `WazuhAlerts` with results, cluster name visible → `screenshots/week-02/W2-06-kql-adx.png`. *Proves:* KQL against your own telemetry.

### Part 11 — Your first Sigma rule (host)

```powershell
PS host> python -m pip install --user sigma-cli
PS host> python -m sigma version
```
(If `sigma` isn't on PATH, use `python -m sigma`.) Read [`detections/sigma/det-002-local-admin-group-add.yml`](../detections/sigma/det-002-local-admin-group-add.yml), then:
```powershell
PS host> python -m sigma check .\detections\sigma\det-002-local-admin-group-add.yml
```
**Expected:** no errors (warnings are fine; note them). Sigma is the vendor-neutral description; the Wazuh XML is the deployed implementation. In Week 4 you'll convert a Sigma rule to KQL and SPL.

---

## F. Detection and investigation summary
| Rule | Simulation | Logs | Built-in parent | Validation | FP control |
|---|---|---|---|---|---|
| DET-001 | Stop WazuhSvc | Manager internal | 504 | Live | Planned maintenance window note |
| DET-002 | `net localgroup Administrators x /add` | Security 4732 | `RULE_4732` (you found it) | Live ×2 | Exclude named provisioning account |
| DET-003 | SSH login from Kali | auth.log | 5715 | logtest + live | Admin host allow-list (negative test) |
| DET-004 | `useradd` | auth.log | 5902 | logtest + live | Package installs creating system users (UID < 1000) |

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W2-01 | `screenshots/week-02/W2-01-discover-analyst-view.png` | Triage view |
| W2-02 | `W2-02-logtest-det003.png` | Rule tested, incl. negative |
| W2-03 | `W2-03-det002-live.png` | Windows custom rule live |
| W2-04 | `W2-04-det001-silent-agent.png` | Telemetry-loss detection |
| W2-05 | `W2-05-vuln-detection.png` | Vulnerability triage |
| W2-06 | `W2-06-kql-adx.png` | KQL on own data |

## H. Deliverables
- `detections/wazuh/soc-lab-w2.xml` (with your real `RULE_4732` ID), committed
- `detections/docs/DET-001.md` … `DET-004.md` (template)
- `detections/sigma/det-002-local-admin-group-add.yml` (checked)
- `detections/kql/W2-basics.kql` with ≥ 5 of your own annotated queries
- `investigations/triage/TRI-001.md` … `TRI-003.md`
- `docs/vulnerability-triage-W2.md`
- Saved searches `W2-1`…`W2-7`, `W2-analyst-view`
- Screenshots W2-01…06; evidence hashes appended

## I. Completion criteria
- [ ] `wazuh-analysisd -t` passes with `soc-lab-w2.xml` deployed
- [ ] DET-001…004 each fired **live** at least once (alert IDs visible in Discover)
- [ ] DET-003 **does not** fire for `192.168.56.1` (negative test documented)
- [ ] Each DET doc has ATT&CK mapping, severity rationale, ≥ 2 FP scenarios, and test evidence links
- [ ] 3 triage records completed with a verdict and justification
- [ ] ≥ 5 KQL queries executed against your own `WazuhAlerts` table
- [ ] `sigma check` passes on the DET-002 Sigma rule
- [ ] Everything committed; NAT cables disconnected

## J. Interview preparation
1. Explain the Wazuh decoder → rule pipeline. Why might a custom rule never fire?
2. What's the difference between `if_sid`, `if_group` and `if_matched_sid`?
3. How did you choose severity for DET-002 vs DET-004?
4. Give two false positives for "user added to Administrators" and how you'd tune without creating a blind spot.
5. What is logon type 3 vs 10? What do sub-status `0xC000006A` and `0xC0000064` tell you?
6. Why is detecting a *silent* agent a security control?
7. Write a KQL query that counts failed logons per user in 5-minute bins.
8. What's the difference between practising KQL in ADX and working in Sentinel?
9. What is Sigma and why would a SOC store rules in it?
10. How did you prioritise the vulnerabilities you found? Why isn't CVSS alone enough?
