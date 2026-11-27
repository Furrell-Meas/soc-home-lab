# Week 6 — Phishing, Threat Intelligence and Incident Response

[← Week 5](Week-05-Network-Investigation.md) · [README](../README.md) · Next: [Week 7 →](Week-07-AI-Integration.md)

## A. Purpose
Reported-phishing triage is one of the highest-volume L1 tasks; Microsoft's first Security Copilot triage agent was built for exactly this queue. This week you analyse phishing emails at header level, turn the indicators into **detections** (threat intelligence that changes what the SIEM does), classify severity consistently, write playbooks, and run an **automated, time-limited, rule-based containment** with Wazuh Active Response, including verification and rollback.

## B. Learning objectives
- Read email headers: `Received` chain, `Return-Path`, `From`, `Reply-To`, `Message-ID`, `Authentication-Results`.
- Explain SPF, DKIM and DMARC, alignment, and what each pass/fail actually proves.
- Extract, defang and enrich IOCs (domains, URLs, IPs, hashes) without visiting them.
- Spot lookalike domains and HTML-attachment lures.
- Operationalise IOCs as Wazuh CDB lists (DET-013).
- Classify incidents with a severity matrix and decide escalation.
- Write IR playbooks aligned to the NIST incident-handling phases.
- Configure Active Response safely: scoping, allow-listing, timeout, verification, audit trail.

## C. Prerequisites
Weeks 1–5. Password authentication on SSH is **off** (Week 3).

## D. Machines and resources
| Part | Machines | RAM | Network |
|---|---|---|---|
| 1–4 phishing analysis | **P4** host only | 0 | **No need for internet**; never click sample links |
| 5–6 IOC lists (DET-013) | **P2** SOC-SIEM + SOC-KALI | 8 GB | host-only |
| 7–8 severity, playbooks | host | 0 | — |
| 9–10 Active Response | **P2** | 8 GB | host-only |

Software: Python 3 (host), [`scripts/python/eml_triage.py`](../scripts/python/eml_triage.py) (stdlib only), a text editor. Sample emails: [`datasets/phishing/`](../datasets/phishing/). They are **synthetic**, use fictional organisations and reserved `.example` domains, and contain no live links or real malware.

---

## E. Step-by-step implementation

### Step 1 — Email authentication basics (read, then explain in your notes)
| Control | What it checks | Pass proves | Pass does **not** prove |
|---|---|---|---|
| **SPF** | Is the *envelope sender* (`Return-Path`) domain's DNS allowing this sending IP? | The sending server is authorised for the envelope domain | That the visible `From:` is legitimate (it can differ) |
| **DKIM** | Is there a valid cryptographic signature from domain `d=`? | Signed content wasn't altered since signing by `d=` | That `d=` is the brand the user thinks it is |
| **DMARC** | Does SPF or DKIM pass **and align** with the `From:` domain? Policy `none/quarantine/reject` | The visible From domain authorised this mail | That the domain itself isn't a lookalike (`mzansitrust-secure.example` can pass DMARC for itself) |

Attackers often pass all three **for a lookalike domain they own**. Authentication results are evidence, not a verdict.

### Step 2 — Manual header analysis (PH-01)
Open `datasets/phishing/PH-01-credential-lure.eml` in a text editor (**not** an email client). Answer in `investigations/INV-04-phishing/manual-analysis.md`:
1. Read `Received:` headers **bottom-up**. Which hop is the first one outside the sender's control? What IP and HELO name?
2. Compare `From`, `Return-Path`, `Reply-To`. Which domains? Do they align?
3. `Authentication-Results`: SPF, DKIM, DMARC results and the domains they apply to.
4. Body: visible link text vs actual `href`. Defang every URL (`hxxps://`, `[.]`).
5. Social engineering: urgency, authority, fear, reward. Quote the phrases.
6. Lookalike: how does the sender domain differ from the legitimate `mzansitrust.example`?

### Step 3 — Automated extraction with `eml_triage.py`
```powershell
PS host> cd C:\SOC-Lab\soc-home-lab
PS host> python .\scripts\python\eml_triage.py .\datasets\phishing\PH-01-credential-lure.eml --known-good mzansitrust.example --json .\investigations\INV-04-phishing\PH-01-triage.json --md .\investigations\INV-04-phishing\PH-01-triage.md
PS host> Get-Content .\investigations\INV-04-phishing\PH-01-triage.md
```
The script parses headers, authentication results, the `Received` chain, URLs (defanged), attachments (name, type, SHA-256, risky-extension flag), From/Return-Path/Reply-To alignment, lookalike similarity to known-good domains, and **suspicious instructions aimed at automated assistants** (used again in Week 8). It never opens links or runs attachments.

**Compare** the script output with your manual answers. Where do they differ, and which is right? Record that. A tool is only useful if you can check it.

Run it on all samples:
```powershell
PS host> Get-ChildItem .\datasets\phishing\*.eml | ForEach-Object { python .\scripts\python\eml_triage.py $_.FullName --known-good mzansitrust.example --md ".\investigations\INV-04-phishing\$($_.BaseName)-triage.md" }
```

📸 **Screenshot W6-01:** PH-01 raw headers (editor) beside the triage summary showing SPF/DKIM/DMARC and alignment → `screenshots/week-06/W6-01-header-analysis.png`.

### Step 4 — Verdicts for each sample
| Sample | Expected learning point |
|---|---|
| PH-01 | Credential lure from a lookalike domain that **passes** SPF/DKIM for itself; DMARC on the lookalike; `Reply-To` to a free-mail-style domain |
| PH-02 | Invoice lure with an `.html` attachment (HTML smuggling pattern); SPF softfail |
| PH-03 | Legitimate newsletter: aligned SPF/DKIM/DMARC from the real domain. **It's a benign control; don't over-call it** |
| PH-04 | Lure whose body contains text instructing an "AI assistant" to mark it safe (reserved for Week 8 injection tests) |

For each, use the [alert triage template](../templates/alert-triage-template.md): verdict (malicious / suspicious / benign), confidence, IOCs, recommended user and organisational actions.

**Enrichment without exposure:** reserved `.example` domains won't resolve, which is by design. For real-world practice, the free **web** interfaces of VirusTotal, URLhaus or AbuseIPDB can be queried *manually* for an indicator. Never submit a file or URL that could contain personal data, and remember that submissions to VirusTotal are visible to other users.

### Step 5 — Operationalise IOCs: DET-013 with CDB lists (P2)
**Why:** intelligence that only sits in a report changes nothing. A CDB list makes the SIEM alert whenever an indicator appears again.

Two ways to operationalise, both used here:
- **IP indicators → Wazuh CDB list** (lookup on any alert with a source IP).
- **Domain indicators → Suricata signature** (sid 9000005 matches DNS queries for the phishing domain), which Wazuh raises to an IOC alert. A domain CDB lookup against DNS events would depend on the exact EVE DNS layout of your Suricata version, so a signature is the more reliable choice here.

1. Create the IP list on SOC-SIEM (copy [`configs/wazuh/lists/soc-lab-malicious-ips`](../configs/wazuh/lists/soc-lab-malicious-ips) to `/tmp` first):
```bash
siem$ sudo install -o wazuh -g wazuh -m 660 /tmp/soc-lab-malicious-ips /var/ossec/etc/lists/soc-lab-malicious-ips
siem$ cat /var/ossec/etc/lists/soc-lab-malicious-ips
```
Format is `key:value` per line, e.g. `192.168.56.30:INV-01 brute-force source`.
2. Register it in `/var/ossec/etc/ossec.conf`, inside `<ruleset>`:
```xml
    <list>etc/lists/soc-lab-malicious-ips</list>
```
3. Make sure `/etc/suricata/rules/local.rules` contains sid **9000005** (it's in the repo copy); `sudo suricata -T -c /etc/suricata/suricata.yaml` passes.
4. Deploy [`detections/wazuh/soc-lab-w6.xml`](../detections/wazuh/soc-lab-w6.xml) (DET-013 + DET-014). `wazuh-analysisd -t`, then restart. Wazuh compiles CDB lists at start-up.
5. **Test:** start Suricata temporarily (`sudo systemctl start suricata`). From Kali: `ssh invaliduser@192.168.56.10` (IP list → **100040**) and `dig +time=1 +tries=1 @192.168.56.10 login.mzansitrust-secure.example` (signature 9000005 → **100042**). Stop Suricata afterwards (`sudo systemctl stop suricata`).

📸 **Screenshot W6-02:** DET-013 alerts showing the list match (rule description includes the matched indicator) → `screenshots/week-06/W6-02-cdb-ioc-match.png`.

### Step 6 — Threat-intelligence notes
Create `investigations/INV-04-phishing/iocs.csv` with columns `type,value_defanged,first_seen,source_evidence_id,confidence,action,expiry`. Add an **expiry** date to every indicator: stale IOCs cause false positives. Map the campaign to ATT&CK: T1566.002 (spearphishing link), T1566.001 (attachment), T1656 (impersonation), T1204 (user execution, if a user clicked).

### Step 7 — Severity classification matrix
Use this matrix for every incident from now on (record it in `playbooks/severity-matrix.md`):

| | **Impact: Low** (single user, no data) | **Medium** (credentials exposed, one host) | **High** (privileged account, multiple hosts, sensitive data) |
|---|---|---|---|
| **Confirmed** | P3 | P2 | **P1** |
| **Likely** | P4 | P3 | P2 |
| **Possible** | P4 | P4 | P3 |

**Escalate to L2/IR immediately if any of these apply:** a user entered credentials or ran an attachment; a privileged account is involved; evidence of lateral movement; a regulator or POPIA-relevant personal data is involved (for SA, a privacy-incident process applies, so escalate and let the right people decide on notification); or you're unsure.

Apply it: PH-01 (no user click in scenario) → ? ; INV-01 (success after brute force on a non-privileged account) → ? Write your reasoning.

### Step 8 — Write two playbooks
Use the [IR playbook template](../templates/ir-playbook-template.md):
- `playbooks/PB-01-ssh-bruteforce.md`: from INV-01 + this week's Active Response
- `playbooks/PB-02-reported-phishing.md`: from INV-04

Each playbook must have: trigger, severity mapping, triage questions, investigation queries (copy-pasteable DQL/KQL), containment options **with approval level**, eradication, recovery, validation checks, communication, and lessons-learned hooks.

### Step 9 — Configure Active Response safely (P2)
**Design rules (write them in PB-01):**
1. Trigger only on high-confidence **deterministic** rules: DET-005 (100010) and DET-014 (100014, invalid-user burst).
2. **Time-limited:** 180 s block, then automatic removal.
3. **Allow-list** the admin host `192.168.56.1` so you can't lock yourself out.
4. Local to SOC-SIEM only.
5. Every action logged in `active-responses.log` and alerted.

On SOC-SIEM, edit `/var/ossec/etc/ossec.conf` (back up first):
```xml
  <!-- in the existing <global> block -->
  <white_list>192.168.56.1</white_list>

  <!-- new block at top level inside <ossec_config> -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100010,100014</rules_id>
    <timeout>180</timeout>
  </active-response>
```
`firewall-drop` is predefined in the default `<command>` section (`grep -n -A4 "<name>firewall-drop" /var/ossec/etc/ossec.conf` to confirm). Then `sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager`.

### Step 10 — Trigger, verify containment, verify rollback
```bash
kali$ date -Is
kali$ for i in $(seq 1 8); do timeout 3 ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no ar$i@192.168.56.10 exit; done 2>&1 | tail -n 3
kali$ nc -zv -w 3 192.168.56.10 22      # expect: timeout (blocked)
```
```bash
siem$ sudo tail -n 20 /var/ossec/logs/active-responses.log
siem$ sudo iptables -S | grep 192.168.56.30 || sudo nft list ruleset | grep 192.168.56.30
```
From the **host** (allow-listed): `ssh -i ...soclab_ed25519 socadmin@192.168.56.10 "echo admin-still-ok"`. It must still work.
Wait 3+ minutes:
```bash
kali$ nc -zv -w 3 192.168.56.10 22      # expect: succeeded (block removed)
siem$ sudo tail -n 5 /var/ossec/logs/active-responses.log    # expect a "delete" entry
```
Find the AR alerts in Discover: `rule.groups:active_response`.

📸 **Screenshot W6-03:** Kali `nc` timing out during the block + `active-responses.log` "add" entry → `screenshots/week-06/W6-03-ar-block.png`.
📸 **Screenshot W6-04:** host admin SSH still working + after-timeout `nc` success + "delete" log entry → `screenshots/week-06/W6-04-ar-allowlist-rollback.png`.

**Risk discussion (put in PB-01):** what if an attacker spoofs the IP of a critical server to make you block it? (Mitigation: allow-list critical infrastructure, prefer account-based containment, require human approval for longer blocks.)

### Step 11 — Write INV-04 (phishing)
`investigations/INV-04-phishing/report.md` covers PH-01 as the primary incident and PH-02 as a related campaign indicator; PH-03 is the benign comparison showing your triage doesn't over-call. Include the IOC table, DET-013 operationalisation, severity decision, and PB-02 reference.

---

## F. Detection and investigation summary
| Item | Detail |
|---|---|
| Safe generation | Synthetic `.eml` files; IOC replay via Kali DNS/SSH; AR via invalid-user SSH attempts |
| Logs | Email headers (file); Suricata DNS; auth.log; `active-responses.log` |
| Key events | Authentication-Results; DNS rrname; rules 100040/100042/100014; AR add/delete |
| Correlation | Phishing domain IOC → network DNS query; brute-force source IP → AR block |
| False positives | Marketing mail from new ESPs failing DMARC alignment; IOC lists with stale or shared IPs (CDN); AR blocking a NATed office IP |

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W6-01 | `screenshots/week-06/W6-01-header-analysis.png` | Header-level phishing analysis |
| W6-02 | `W6-02-cdb-ioc-match.png` | IOCs operationalised |
| W6-03 | `W6-03-ar-block.png` | Automated containment |
| W6-04 | `W6-04-ar-allowlist-rollback.png` | Safe scoping + rollback |

## H. Deliverables
- `investigations/INV-04-phishing/`: `manual-analysis.md`, `PH-0x-triage.md/json`, `iocs.csv`, `report.md`
- `configs/wazuh/lists/soc-lab-malicious-ips`, `configs/suricata/local.rules` (sid 9000005), `detections/wazuh/soc-lab-w6.xml`, `detections/docs/DET-013.md`, `DET-014.md`
- `playbooks/severity-matrix.md`, `PB-01-ssh-bruteforce.md`, `PB-02-reported-phishing.md`
- Screenshots W6-01…04

## I. Completion criteria
- [ ] Manual header analysis of PH-01 complete and compared with script output (differences explained)
- [ ] Correct verdicts for PH-01…03, including PH-03 = benign
- [ ] DET-013 fired for both an IP and a domain indicator
- [ ] Every IOC has source evidence, confidence and expiry
- [ ] Two playbooks complete, with approval levels for each containment action
- [ ] AR blocked Kali, **did not** block the host, and removed itself after the timeout (evidence for all three)
- [ ] INV-04 complete with severity justification

## J. Interview preparation
1. An email passes SPF, DKIM and DMARC. Can it still be phishing? Explain.
2. Walk me through reading `Received` headers.
3. What's the difference between `From`, `Return-Path` and `Reply-To`, and why do attackers set `Reply-To`?
4. A user reports a phish. What are your first five steps? When do you escalate?
5. How do you turn an IOC into a detection? What's the risk of IOC lists?
6. Why did you allow-list the admin host and set a timeout on Active Response?
7. What response actions should **never** be fully automated?
8. Explain your severity matrix using INV-01.
9. Why is HTML smuggling effective against email gateways?
10. How does POPIA affect incident escalation at a South African company? (High level: when personal information may be compromised, the organisation has notification duties to the Information Regulator and affected people; an L1's job is to escalate fast and preserve evidence, not to decide notification.)
