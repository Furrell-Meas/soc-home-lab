# Week 3 — Authentication Attacks and Incident Investigation

[← Week 2](Week-02-Detection-Engineering.md) · [README](../README.md) · Next: [Week 4 →](Week-04-Endpoint-Investigation.md)

## A. Purpose
Credential attacks are among the most common alerts an L1 analyst triages. The hard part isn't seeing failed logins. It's answering **"did any attempt succeed, and what happened next?"** This week you run an authorised brute-force attack, investigate it end to end, correlate failures with a success, build a timeline, tune detections, respond, validate the fix, and write your first **professional incident report (INV-01)**.

Process for every scenario from now on:
**Simulation → Detection → Triage → Investigation → Evidence Correlation → Root-Cause Assessment → Response → Validation → Reporting**

## B. Learning objectives
- Conduct a controlled, scoped password-guessing simulation and document the rules of engagement.
- Distinguish brute force, password spraying and credential stuffing in the logs.
- Correlate failures → success → post-authentication activity by source IP, user and time.
- Write frequency-based and sequence-based Wazuh rules; tune thresholds with evidence.
- Analyse Windows 4625 sub-status codes and 4740 lockouts.
- Build a deterministic timeline from exported alerts.
- Separate facts, interpretations and hypotheses in a report.
- Express the same detection in KQL.

## C. Prerequisites
- Week 2 complete (rule deployment workflow, logtest, templates).
- Read the [Incident Report template](../templates/incident-report-template.md) and [Writing evidence-based findings](../templates/writing-evidence-based-findings.md).

## D. Machines and resources
| Scenario | Machines | RAM | Network |
|---|---|---|---|
| **A** — SSH brute force (main report) | **P2** SOC-SIEM + SOC-KALI | 8 GB | host-only only; all NAT cables **off** |
| **B** — Windows failed logons + lockout | **P1** SOC-SIEM + SOC-WIN (shut Kali first) | 10 GB | host-only only |
| Analysis, KQL, report | P4 (host) | 0 | internet for ADX |

Software: hydra (preinstalled on Kali), jq, Python 3 (host), ADX free cluster.

---

## E. Step-by-step implementation

### Step 1 — Rules of engagement (write before attacking)
Create `investigations/INV-01-ssh-bruteforce/roe.md`:
```markdown
# Rules of Engagement — INV-01
- Authorised by: <your name> (lab owner)
- Scope: 192.168.56.10 (SOC-SIEM) TCP/22 only, account `jdoe` only
- Source: 192.168.56.30 (SOC-KALI)
- Window: <date> <start>–<end> SAST
- Method: hydra, 20-word list, max 4 parallel tasks
- Out of scope: any other host/port/account, DoS, internet
- Stop condition: credential found, or 15 minutes elapsed
- Rollback: delete jdoe, restore sshd_config from backup
```
**Why:** real purple-team and pentest work always starts with written scope. It also lets you show that every log line in the report came from authorised testing.

### Step 2 — Prepare the target account (SOC-SIEM)
```bash
siem$ sudo cp /etc/ssh/sshd_config /root/sshd_config.bak-w3; sudo cp -r /etc/ssh/sshd_config.d /root/sshd_config.d.bak-w3
siem$ sudo sshd -T | grep -Ei "^(passwordauthentication|maxauthtries|permitrootlogin)"
siem$ sudo useradd -m -s /bin/bash -c "INV-01 test account" jdoe
siem$ echo 'jdoe:Spring2026!' | sudo chpasswd
```
If `passwordauthentication no`, find the file that sets it (`sudo grep -ri passwordauthentication /etc/ssh/`) and change it to `yes` for this exercise, then `sudo systemctl reload ssh`. Record that change. It is the **security weakness** the scenario relies on.

### Step 3 — Pre-attack baseline
Record a clean baseline so you can tell what changed:
```bash
siem$ date -Is
siem$ sudo jq -c 'select(.data.srcip=="192.168.56.30")' /var/ossec/logs/alerts/alerts.json | wc -l
```
Write both values in your case notes.

### Step 4 — Deploy the Week 3 detections
Read [`detections/wazuh/soc-lab-w3.xml`](../detections/wazuh/soc-lab-w3.xml):
- **DET-005** (100010): ≥ 5 SSH authentication failures from one source within 60 s (T1110.001). The built-in 5763 waits for 8 in 120 s; you'll compare them.
- **DET-006** (100011): SSH **success** from a source that triggered DET-005 within the previous 10 minutes (T1110.001 → T1078). This is the alert that matters most.
- **DET-007** (100012/100013): Windows failed logons against one account, then lockout. It ships **commented out** with placeholders; you enable it in Scenario B (Step 12) once you know the built-in rule IDs for 4625 and 4740.

Deploy `soc-lab-w3.xml` now (DET-005/006 active) with the Week 2 workflow and `wazuh-analysisd -t`.

**Logic test with `wazuh-logtest`** (state is kept within one logtest session, so frequency rules can be tested):
```bash
siem$ sudo /var/ossec/bin/wazuh-logtest
```
Paste these lines one by one, changing the PID each time (`sshd[3001]`, `[3002]`, ...):
```text
Nov 27 11:00:01 soc-siem sshd[3001]: Failed password for jdoe from 192.168.56.30 port 40001 ssh2
```
…×5, then:
```text
Nov 27 11:00:09 soc-siem sshd[3010]: Accepted password for jdoe from 192.168.56.30 port 40010 ssh2
```
**Expected:** early failures → `5760`; around the 5th failure → `100010` (Wazuh's exact trigger count for `frequency` can differ by one, so **record the number you observe**); the accepted line → `100011` (level 13). If the accepted line shows `100003` instead, that is DET-003 from Week 2. DET-006 is chained under both 5715 and 100003 so it still wins as the deeper match; check that you deployed both files.

📸 **Screenshot W3-01:** logtest showing 100010 on the 5th failure and 100011 on success → `screenshots/week-03/W3-01-logtest-sequence.png`.

### Step 5 — Scenario A: run the attack (Kali)
```bash
kali$ mkdir -p ~/inv01 && cd ~/inv01
kali$ cat > w3-wordlist.txt <<'EOF'
123456
password
qwerty
letmein
admin
welcome
Password1
iloveyou
monkey
dragon
sunshine
football
Winter2025!
Summer2025!
Autumn2025!
P@ssw0rd
Welcome1
Johannesburg1
Changeme123
Spring2026!
EOF
kali$ date -Is | tee attack-start.txt
kali$ hydra -l jdoe -P w3-wordlist.txt -t 4 -f -V ssh://192.168.56.10 2>&1 | tee hydra-output.txt
kali$ date -Is | tee attack-end.txt
```
- `-l jdoe` single user (brute force, not spraying); `-P` wordlist; `-t 4` parallel tasks (gentle, keeps the noise readable); `-f` stop at first valid credential; `-V` print each attempt.

**Expected:** a line `[22][ssh] host: 192.168.56.10   login: jdoe   password: Spring2026!`.

**Post-authentication activity** (simulates an intruder looking around, T1033/T1082/T1087):
```bash
kali$ ssh jdoe@192.168.56.10 'id; hostname; uname -a; cat /etc/passwd | tail -n 5; sudo -n -l 2>&1; ls -la ~' | tee post-auth.txt
```
`sudo -n -l` fails (jdoe isn't a sudoer). The failure is logged, which gives you a post-compromise privilege-escalation attempt to find.

### Step 6 — Detection and triage (dashboard)
Discover, time range = attack window ± 5 min:
```text
data.srcip:192.168.56.30 or data.srcuser:jdoe or data.dstuser:jdoe
```
Answer in your triage record (`investigations/INV-01-ssh-bruteforce/triage.md`, [template](../templates/alert-triage-template.md)):
1. Which rules fired, in what order? (5760, 100010, 5763, 5715, 100011, sudo-related...)
2. How many failures before success? Over what duration?
3. Was it one user (brute force) or many users (spraying)?
4. **Did it succeed?** What evidence proves it?
5. What did the account do after logging in?
6. Initial severity and why. Escalate?

📸 **Screenshot W3-02:** Discover timeline histogram + table showing the failure burst then 100011 → `screenshots/week-03/W3-02-detection-sequence.png`. *Proves:* detection of the full attack sequence.
📸 **Screenshot W3-03:** the 100011 alert expanded (srcip, dstuser, rule.mitre) → `screenshots/week-03/W3-03-det006-success-after-bf.png`.

### Step 7 — Export evidence and hash it
```powershell
PS host> scp C:\SOC-Lab\soc-home-lab\scripts\linux\export_alerts.sh socadmin@192.168.56.10:/tmp/
```
```bash
siem$ chmod +x /tmp/export_alerts.sh
siem$ sudo /tmp/export_alerts.sh INV-01 "<attack-start ISO>" "<attack-end ISO + 10 min>" '192.168.56.30|jdoe'
siem$ sudo grep -E "sshd|sudo" /var/log/auth.log > /tmp/INV-01/auth.log.extract && sudo chown socadmin /tmp/INV-01/*
```
The script filters `alerts.json` by time window and pattern, writes JSONL plus a SHA-256 manifest. Read the script first: it prints exactly what it does.
```powershell
PS host> New-Item -ItemType Directory -Force C:\SOC-Lab\soc-home-lab\evidence\raw\INV-01 | Out-Null
PS host> scp socadmin@192.168.56.10:/tmp/INV-01/* C:\SOC-Lab\soc-home-lab\evidence\raw\INV-01\
PS host> scp kali@192.168.56.30:~/inv01/*.txt C:\SOC-Lab\soc-home-lab\evidence\raw\INV-01\   # adjust Kali username
PS host> cd C:\SOC-Lab\soc-home-lab
PS host> Get-FileHash .\evidence\raw\INV-01\* -Algorithm SHA256 | ForEach-Object { "$($_.Hash)  $(Split-Path $_.Path -Leaf)" } | Tee-Object -Append .\evidence\hashes\INV-01-sha256.txt
```
Compare the SIEM-side manifest hashes with the host-side hashes. **They must match.** That proves the files weren't altered in transit.

### Step 8 — Build the timeline (deterministic)
```powershell
PS host> python .\scripts\python\timeline.py .\evidence\raw\INV-01\INV-01-alerts.jsonl --md .\investigations\INV-01-ssh-bruteforce\timeline.md
```
Then add rows for the **non-SIEM** evidence (hydra start/end, post-auth commands from `post-auth.txt`, sshd_config change) using the [timeline template](../templates/investigation-timeline-template.md), marking each row's source.

Calculate and record: time-to-compromise (first failure → success), detection latency (event time → alert `timestamp`), attempts per second.

### Step 9 — Root-cause assessment
Fill in the *Security weakness assessment* section of the report. Separate:
- **Confirmed weaknesses** (with evidence): password authentication enabled; weak password present in a common list; no rate-limiting or lockout on SSH; `MaxAuthTries` default.
- **Not confirmed / not applicable**: e.g. "no privilege escalation occurred". The evidence is the `sudo` failure plus no root activity in auth.log. State exactly what you checked.

### Step 10 — Response and validation
**Containment & eradication** (record exact time of each action):
```bash
siem$ sudo pkill -u jdoe; sudo usermod -L jdoe; sudo chage -E 0 jdoe        # kill sessions, lock, expire
siem$ sudo grep -rl -i "^PasswordAuthentication yes" /etc/ssh/ | xargs -r sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/I'
siem$ echo "PasswordAuthentication no" | sudo tee /etc/ssh/sshd_config.d/99-soc-hardening.conf
siem$ echo "MaxAuthTries 3" | sudo tee -a /etc/ssh/sshd_config.d/99-soc-hardening.conf
siem$ sudo sshd -t && sudo systemctl reload ssh
siem$ sudo sshd -T | grep -Ei "^(passwordauthentication|maxauthtries)"
```
⚠️ Before turning off password auth, **make sure your host login uses an SSH key**, or you'll lock yourself out. If you still use a password:
```powershell
PS host> ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\soclab_ed25519
PS host> type $env:USERPROFILE\.ssh\soclab_ed25519.pub | ssh socadmin@192.168.56.10 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
PS host> ssh -i $env:USERPROFILE\.ssh\soclab_ed25519 socadmin@192.168.56.10 "echo key-login-ok"
```
**Validation** (the attack must now fail):
```bash
kali$ hydra -l jdoe -P w3-wordlist.txt -t 4 -f ssh://192.168.56.10 2>&1 | tail -n 5
kali$ ssh -o PreferredAuthentications=password jdoe@192.168.56.10
```
**Expected:** hydra reports the target doesn't support password authentication / 0 valid passwords; ssh says `Permission denied (publickey)`.

📸 **Screenshot W3-04:** the failed re-test (hydra + ssh denial) → `screenshots/week-03/W3-04-validation-retest.png`. *Proves:* remediation verified, not just recommended.

> **Week 6 note:** password authentication stays **off** from now on. Week 6's Active Response demo uses invalid-user SSH attempts, which sshd still logs before authentication, so you never need to re-open this weakness.

### Step 11 — Tuning (evidence-based)
Answer with numbers from your export:
- How many failures did hydra generate per minute? Would DET-005 (5 in 60 s) catch a **slow** attack at 1 attempt/minute? (No.) Write a *low-and-slow* variant idea (e.g. 20 failures in 1 hour, `timeframe="3600"`) and its FP risk.
- DET-005 ships with `ignore="60"` (suppresses repeats from the same rule for 60 s). Temporarily remove it, re-run the attack, and compare alert counts. Document why you keep or change it.
- Did a legitimate typo by you trigger anything? (Run a 2-failure-then-success test from the host and confirm DET-006 does **not** fire, because DET-005 needs 5 failures.)

Record everything in `detections/docs/DET-005.md` and `DET-006.md`.

### Step 12 — Scenario B: Windows failed logons and lockout (pair P1)
Shut down Kali, start SOC-WIN.
```powershell
PS win> net accounts /lockoutthreshold:5 /lockoutwindow:15 /lockoutduration:1
PS win> net accounts | Select-String "Lockout"
PS win> cd C:\SOC-Lab-Scripts      # copy scripts\windows\Simulate-FailedLogons.ps1 here (shared clipboard or a VirtualBox shared folder)
PS win> Get-Content .\Simulate-FailedLogons.ps1      # read it first
PS win> .\Simulate-FailedLogons.ps1 -TargetUser labuser -Attempts 7
```
The script makes repeated SMB authentications to `\\127.0.0.1\IPC$` as `labuser` with wrong passwords, which produces 4625 (logon type 3), then 4740 once the threshold is hit. `lockoutduration:1` makes the lab lockout clear after 1 minute.

1. Find the built-in rule IDs: Discover → `agent.name:SOC-WIN and data.win.system.eventID:(4625 or 4740)`. Put them into DET-007's placeholders, remove the comment markers around the DET-007 group, deploy (`wazuh-analysisd -t` first), wait 2 minutes for the lockout to clear, and re-run the script.
2. Investigate: `subStatus` values, `logonType`, `ipAddress` (127.0.0.1 or ::1 here; note in the report that a real attack would show a remote IP), and the `targetDomainName` field of 4740.
3. Restore the default policy afterwards: `net accounts /lockoutthreshold:0`. Record that change too.

📸 **Screenshot W3-05:** DET-007 (100012) and the 4740 lockout alert (100013) for `labuser` → `screenshots/week-03/W3-05-windows-lockout.png`.

Include Scenario B in INV-01 as a **supporting section** ("same detection logic on Windows").

### Step 13 — KQL version (host)
Ingest `INV-01-alerts.jsonl` into your ADX free cluster as table `INV01`. Then save in [`detections/kql/INV-01-hunting.kql`](../detections/kql/INV-01-hunting.kql) and run:
```kql
let window = 10m;
let failures = INV01
    | where tostring(rule.id) in ("5760", "100010")
    | summarize Failures = count(), FirstFail = min(todatetime(timestamp)), LastFail = max(todatetime(timestamp))
        by SrcIp = tostring(data.srcip), User = tostring(data.dstuser);
let successes = INV01
    | where tostring(rule.id) in ("5715", "100011")
    | project SuccessTime = todatetime(timestamp), SrcIp = tostring(data.srcip), User = tostring(data.dstuser);
failures
| where Failures >= 5
| join kind=inner successes on SrcIp, User
| where SuccessTime between (LastFail .. (LastFail + window))
| project SrcIp, User, Failures, FirstFail, LastFail, SuccessTime, TimeToCompromise = SuccessTime - FirstFail
```
(If `dstuser` is empty in your data, check which field holds the user: `INV01 | take 5`.)

📸 **Screenshot W3-06:** query result showing Kali IP, jdoe, failure count and TimeToCompromise → `screenshots/week-03/W3-06-kql-correlation.png`.

### Step 14 — Write INV-01
Copy [`templates/incident-report-template.md`](../templates/incident-report-template.md) to `investigations/INV-01-ssh-bruteforce/report.md` and complete **every** section. Tag statements `[FACT]`, `[INTERPRETATION]`, `[HYPOTHESIS]`, `[CONFIRMED WEAKNESS]`, `[RECOMMENDATION]`, `[ACTION TAKEN]` as described in the [writing guide](../templates/writing-evidence-based-findings.md). Every `[FACT]` cites an evidence ID from the Evidence Index.

Clean up after the report: `siem$ sudo userdel -r jdoe` (keep the evidence; delete the account).

---

## F. Detection and investigation summary
| Item | Detail |
|---|---|
| Safe activity generation | Scoped hydra run from Kali against a dedicated account; Windows SMB loopback failures against `labuser` |
| Logs that should record it | `/var/log/auth.log` (sshd, sudo, PAM); Windows Security 4625, 4740, 4624 |
| Events to investigate | sshd `Failed password`, `Accepted password`, sudo failure; Wazuh 5760, 5763, 5715, 100010, 100011, sudo rules |
| Finding them in the SIEM | `data.srcip:192.168.56.30`, `rule.id:(100010 or 100011)` |
| Correlation keys | source IP + target user + time window |
| Tuning | thresholds, `ignore`, low-and-slow variant, admin typo negative test |
| False positives | user typos (2–3 failures), misconfigured service account retrying with an old password, vulnerability scanners from known IPs |
| Documentation | triage record, timeline, INV-01 report, DET-005/006/007 docs |

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W3-01 | `screenshots/week-03/W3-01-logtest-sequence.png` | Rule sequence logic |
| W3-02 | `W3-02-detection-sequence.png` | Attack detected end to end |
| W3-03 | `W3-03-det006-success-after-bf.png` | Compromise indicator alert |
| W3-04 | `W3-04-validation-retest.png` | Remediation verified |
| W3-05 | `W3-05-windows-lockout.png` | Windows variant |
| W3-06 | `W3-06-kql-correlation.png` | KQL correlation |

## H. Deliverables
- `investigations/INV-01-ssh-bruteforce/`: `roe.md`, `triage.md`, `timeline.md`, `report.md`
- `evidence/hashes/INV-01-sha256.txt`; raw evidence on the host (git-ignored); sanitised excerpts in `evidence/sanitised/INV-01/`
- `detections/wazuh/soc-lab-w3.xml` (placeholders filled), `detections/docs/DET-005..007.md`
- `detections/kql/INV-01-hunting.kql`
- Screenshots W3-01…06

## I. Completion criteria
- [ ] RoE written **before** the attack timestamp
- [ ] DET-005 and DET-006 fired **live**; DET-006 did **not** fire for a 2-failure admin typo
- [ ] Evidence hashes match between SOC-SIEM manifest and host
- [ ] Timeline contains SIEM and non-SIEM sources, each row with a source reference
- [ ] Time-to-compromise and detection latency calculated from evidence
- [ ] Re-test after remediation **fails** (screenshot)
- [ ] Windows Scenario B: 4625 burst + 4740 alerted with DET-007
- [ ] INV-01 report has all 17 sections; every [FACT] cites evidence; limitations section mentions "SIEM host was the target"
- [ ] KQL correlation query returns the attack
- [ ] Test account deleted; lockout policy restored; changes recorded

## J. Interview preparation
1. How do you tell brute force from password spraying from credential stuffing in logs?
2. You see 200 failed logins and one success from the same IP. Walk me through your next 10 minutes.
3. What does DET-006 detect that 5763 doesn't? Why is it higher severity?
4. How would an attacker evade your 5-in-60-seconds threshold? How would you catch them?
5. What do 4625 sub-status codes tell you? What's in 4740 that helps find the source?
6. How did you prove your remediation worked?
7. In your report, give one fact, one interpretation and one hypothesis, and explain the difference.
8. How did you protect evidence integrity?
9. Why was attacking the SIEM host a limitation, and how would a production design differ?
10. Explain your KQL join: what are its failure modes?
