# Week 5 — Network Security Monitoring

[← Week 4](Week-04-Endpoint-Investigation.md) · [README](../README.md) · Next: [Week 6 →](Week-06-Phishing-and-Response.md)

## A. Purpose
Endpoint logs tell you what happened on a host; network telemetry tells you who talked to whom, and it can't be wiped by an attacker on the endpoint. SA L2 and DFIR adverts name Wireshark, tcpdump and Snort-style IDS. This week you add **Suricata** to SOC-SIEM, feed its alerts into Wazuh, capture and analyse packets, write a custom IDS signature, and correlate network alerts with host logs in **INV-03**.

## B. Learning objectives
- Deploy Suricata in IDS mode with ET Open rules; configure `HOME_NET` correctly.
- Read Suricata EVE JSON (`alert`, `flow`, `dns`, `http`, `ssh`, `anomaly`) and use Community ID.
- Ingest EVE JSON into Wazuh and write a correlation rule over IDS alerts.
- Capture traffic with tcpdump; analyse it in Wireshark/tshark (conversations, protocol hierarchy, SYN scan patterns, DNS, HTTP metadata).
- Write and test a Suricata signature.
- Correlate a network indicator with endpoint evidence (sshd logs, web server logs).
- Recognise what network monitoring **can't** see (encrypted payloads, host-internal activity).

## C. Prerequisites
Snapshot `W4-complete` of SOC-SIEM taken (**required**: this week changes SIEM configuration).

## D. Machines and resources
| Part | Machines | RAM | Network |
|---|---|---|---|
| Install Suricata (Steps 1–4) | SOC-SIEM alone, **raised to 7 GB for this week** | 7 GB | NAT **on** for packages/rules, then off |
| Scenarios (Steps 5–9) | **P2** SOC-SIEM (7 GB) + SOC-KALI (2 GB) | 9 GB | host-only only |
| PCAP analysis, public PCAP (Steps 10–12) | P4 host (Wireshark) | 0 | — |

Raise SOC-SIEM RAM (VM off): `VBoxManage modifyvm "SOC-SIEM" --memory 7168`. Set it back to 6144 at the end of the week. Suricata with the full ET Open ruleset needs several hundred MB on top of Wazuh.

---

## E. Step-by-step implementation

### Step 1 — Install Suricata 8 (OISF stable PPA)
```bash
siem$ sudo apt-get install -y software-properties-common
siem$ sudo add-apt-repository -y ppa:oisf/suricata-stable
siem$ sudo apt-get update && sudo apt-get install -y suricata
siem$ suricata -V
```
**Expected:** `This is Suricata version 8.0.x RELEASE`.

### Step 2 — Configure Suricata
```bash
siem$ sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.orig
siem$ sudo sed -i 's|^\(\s*HOME_NET:\).*|\1 "[192.168.56.10/32,192.168.56.20/32]"|' /etc/suricata/suricata.yaml
siem$ sudo sed -i 's|^\(\s*EXTERNAL_NET:\).*|\1 "!$HOME_NET"|' /etc/suricata/suricata.yaml
siem$ sudo sed -i 's/interface: eth0/interface: enp0s3/' /etc/suricata/suricata.yaml
siem$ sudo sed -i 's/^\(\s*community-id:\) false/\1 true/' /etc/suricata/suricata.yaml
siem$ grep -nE 'HOME_NET:|EXTERNAL_NET:|interface: enp0s3|community-id:' /etc/suricata/suricata.yaml | head
```
- `HOME_NET` = the assets you defend (SOC-SIEM, SOC-WIN). Kali is deliberately **outside** it, so inbound rules (`$EXTERNAL_NET -> $HOME_NET`) apply to its traffic. A wrong `HOME_NET` is the most common reason an IDS stays quiet.
- `interface: enp0s3` = the host-only lab NIC (under `af-packet:`).
- `community-id: true` adds a standard flow hash, so the same connection can be matched across Suricata, Wireshark and Zeek.

Also, in the `af-packet:` section, set `threads: 1` (saves CPU on a 2-vCPU VM).

### Step 3 — Rules: ET Open + custom
```bash
siem$ sudo suricata-update
siem$ sudo install -m 644 /dev/null /etc/suricata/rules/local.rules
```
Copy [`configs/suricata/local.rules`](../configs/suricata/local.rules) into `/etc/suricata/rules/local.rules` (scp, then `sudo cp`). Register it: in `suricata.yaml` under `rule-files:` add a line `  - /etc/suricata/rules/local.rules`, then:
```bash
siem$ sudo suricata -T -c /etc/suricata/suricata.yaml -v 2>&1 | tail -n 5
siem$ sudo systemctl enable --now suricata && sleep 20 && systemctl is-active suricata
siem$ free -h
```
**Expected:** `Configuration provided was successfully loaded`, ~40–50k rules loaded, `active`, and ≥ 500 MB still available in `free -h`.
**Troubleshooting:** memory pressure → in `suricata.yaml` set `detect: profile: low`; or disable unneeded categories by adding e.g. `group:emerging-games.rules` lines to `/etc/suricata/disable.conf` and re-running `suricata-update`.

### Step 4 — Send Suricata alerts to Wazuh
On SOC-SIEM, add to `/var/ossec/etc/ossec.conf` (inside `<ossec_config>`, back up first):
```xml
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
```
Deploy [`detections/wazuh/soc-lab-w5.xml`](../detections/wazuh/soc-lab-w5.xml) (DET-012) with the usual workflow, then restart the manager.

Quick self-test: open an SSH session from the host to SOC-SIEM, then confirm `eve.json` is growing and contains flow/ssh records: `sudo tail -n 5 /var/log/suricata/eve.json | jq -r .event_type`. Detection tests come in Step 6.

Disconnect SOC-SIEM's NAT cable. Snapshot is optional; `W4-complete` is your rollback.

### Step 5 — Start packet capture (SOC-SIEM, before scenarios)
```bash
siem$ sudo mkdir -p /var/tmp/INV-03 && cd /var/tmp/INV-03
siem$ sudo tcpdump -i enp0s3 -s 0 -w INV-03.pcap 'host 192.168.56.30' &
siem$ date -Is | sudo tee scenario-start.txt
```
`-s 0` full packets; the BPF filter keeps only Kali traffic (smaller file, relevant evidence).

### Step 6 — Run network scenarios from Kali (P2)
Start a test web server on SOC-SIEM in a **second** SSH session first: `siem$ cd ~/w4www && python3 -m http.server 8080 --bind 192.168.56.10` (and `sudo ufw allow from 192.168.56.30 to any port 8080 proto tcp`).

```bash
kali$ mkdir -p ~/inv03 && cd ~/inv03 && date -Is | tee s1-start.txt
# S1: TCP SYN port scan (reconnaissance, T1046)
kali$ sudo nmap -sS -p 1-1024,8080 -T3 192.168.56.10 -oN s1-nmap-syn.txt
# S2: service/version detection (more intrusive; NSE probes generate HTTP signatures)
kali$ sudo nmap -sV -p 22,8080 192.168.56.10 -oN s2-nmap-sv.txt
# S3: suspicious HTTP: custom marker user agent + directory probing
kali$ for p in / /admin /.env /wp-login.php /backup.zip; do curl -s -o /dev/null -w "%{http_code} $p\n" -A "SOC-LAB-UA" http://192.168.56.10:8080$p; done | tee s3-http.txt
# S4: DNS query for a lab "blocklisted" domain (no DNS server answers; the query is still on the wire)
kali$ dig +time=1 +tries=1 @192.168.56.10 update.evil-c2.example A | tee s4-dns.txt
# S5: SSH connection burst (password auth is off since Week 3; connections are still logged)
kali$ for i in $(seq 1 12); do timeout 3 ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no probe$i@192.168.56.10 exit; done 2>&1 | tail -n 3
kali$ date -Is | tee s-end.txt
```
Then stop the capture on SOC-SIEM: `siem$ sudo pkill tcpdump; date -Is | sudo tee scenario-end.txt; ls -l /var/tmp/INV-03`. Stop the web server and remove the ufw 8080 rule.

### Step 7 — Detection in Wazuh
Discover, scenario window:
```text
rule.groups:suricata and data.src_ip:192.168.56.30
```
Add columns `data.alert.signature`, `data.alert.signature_id`, `data.dest_port`, `data.alert.category`, `rule.id`.
Also check: `rule.id:100030` (DET-012 correlation), and `data.alert.signature_id:(9000001 or 9000002 or 9000003 or 9000004)` (your custom signatures; 9000004 = `/.env` probe).

📸 **Screenshot W5-01:** Suricata alerts from Kali in Wazuh with signature and dest port columns → `screenshots/week-05/W5-01-suricata-in-wazuh.png`.
📸 **Screenshot W5-02:** DET-012 correlation alert expanded → `screenshots/week-05/W5-02-det012-correlation.png`.

### Step 8 — Read EVE JSON directly (beyond alerts)
```bash
siem$ sudo jq -c 'select(.src_ip=="192.168.56.30" and .event_type=="alert") | {ts:.timestamp, sig:.alert.signature, sid:.alert.signature_id, dport:.dest_port, cid:.community_id}' /var/log/suricata/eve.json | head -n 20
siem$ sudo jq -c 'select(.event_type=="dns" and .src_ip=="192.168.56.30") | {ts:.timestamp, q:.dns.rrname // .dns.queries[0].rrname, type:.dns.type}' /var/log/suricata/eve.json
siem$ sudo jq -c 'select(.event_type=="http" and .src_ip=="192.168.56.30") | {ts:.timestamp, url:.http.url, ua:.http.http_user_agent, status:.http.status}' /var/log/suricata/eve.json
siem$ sudo jq -r 'select(.event_type=="flow" and .src_ip=="192.168.56.30") | .dest_port' /var/log/suricata/eve.json | sort -n | uniq -c | sort -rn | head
```
(EVE field layouts differ slightly between Suricata versions. If a field is null, inspect one record with `jq . | head -n 60`.)

Export: `sudo cp /var/log/suricata/eve.json /var/tmp/INV-03/eve-full.json && sudo /tmp/export_alerts.sh INV-03 <start> <end> '192.168.56.30'`.

### Step 9 — Network ↔ host correlation
For **S5 (SSH burst)** and **S3 (HTTP probing)**, line up three sources by time and Community ID / 5-tuple:
| Network (Suricata/PCAP) | Host (auth.log / http.server output) | Wazuh alert |
|---|---|---|
| SYNs to 22 from .30, ET SSH scan signature | `sshd[...]: Connection closed by invalid user probe7 192.168.56.30 port ... [preauth]` | sshd rules for .30 |
| HTTP GET `/.env` UA `SOC-LAB-UA` | `http.server` console: `"GET /.env HTTP/1.1" 404` | sid 9000002 |

```bash
siem$ sudo grep -E "192\.168\.56\.30" /var/log/auth.log | tail -n 15
```
Write the correlation table in `investigations/INV-03-network-recon/correlation.md`. **State what network data could not tell you**: e.g. whether `probe7` existed on the host, or what a TLS session contained.

📸 **Screenshot W5-03:** side-by-side (or two panes) Suricata/Wazuh alert + matching auth.log lines with the same source port → `screenshots/week-05/W5-03-network-host-correlation.png`.

### Step 10 — PCAP analysis on the host (P4)
Shut down both VMs first. Copy `INV-03.pcap` to `evidence\raw\INV-03\` and hash it.

**Wireshark:**
1. *Statistics → Protocol Hierarchy*: which protocols? 
2. *Statistics → Conversations → TCP*: how many distinct ports did .30 touch?
3. Filter `tcp.flags.syn==1 && tcp.flags.ack==0`: the scan. Then `tcp.flags.reset==1`: closed-port responses. Why does a SYN scan look like this?
4. Filter `http.request` → *Follow → HTTP Stream* on `/.env`: see the user agent.
5. Filter `dns`: the query for `update.evil-c2.example` and the lack of a response.
6. Filter `ssh` → note client version strings from Kali.

**tshark (scriptable evidence):**
```powershell
PS host> $t = "C:\Program Files\Wireshark\tshark.exe"; $p = ".\evidence\raw\INV-03\INV-03.pcap"
PS host> & $t -r $p -q -z io,phs
PS host> & $t -r $p -q -z conv,tcp | Select-Object -First 25
PS host> & $t -r $p -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -e tcp.dstport | Sort-Object {[int]$_} -Unique | Measure-Object
PS host> & $t -r $p -Y "http.request" -T fields -e frame.time -e http.request.uri -e http.user_agent
PS host> & $t -r $p -Y "dns.flags.response==0" -T fields -e frame.time -e dns.qry.name
```
Save outputs to `investigations/INV-03-network-recon/pcap-analysis.md`.

📸 **Screenshot W5-04:** Wireshark Conversations/IO graph showing the scan burst → `screenshots/week-05/W5-04-wireshark-scan.png`.
📸 **Screenshot W5-05:** HTTP stream with the `SOC-LAB-UA` request to `/.env` → `screenshots/week-05/W5-05-wireshark-http.png`.

### Step 11 — Tune your custom signatures
Look at `configs/suricata/local.rules`:
- Did sid 9000001 (SSH SYN threshold) fire once per source per window, or flood? Adjust `threshold`/`detection_filter` and note before/after counts.
- Would 9000002 catch a real scanner that doesn't use your marker UA? (No: it's a **test signature**. Write a more realistic variant matching `/.env` probes, and its FP risk.)
- Re-test with `suricata -T`, restart, and re-run only the relevant scenario.

### Step 12 — (Optional) Public PCAP exercise
Choose one beginner exercise from a reputable public training source (e.g. *malware-traffic-analysis.net* exercises, which publish questions and answers).

**Safety rules:** these contain **real malicious traffic**. Download only on the host, open only in Wireshark, **never** use *File → Export Objects* to save or open files, and expect Defender to flag archives. Work in a dedicated folder excluded from cloud sync. Answer the exercise questions (infected host IP, MAC, hostname, user, IOCs) in `investigations/PCAP-01/notes.md`, and compare with the published answers. Be honest about which ones you missed.

### Step 13 — Clean up and write INV-03
```bash
siem$ sudo systemctl disable --now suricata
siem$ systemctl is-enabled suricata     # expect: disabled
```
Leave the `eve.json` `<localfile>` block in `ossec.conf`; it is harmless while Suricata is off, and Week 6 may reuse it.
VM off → `VBoxManage modifyvm "SOC-SIEM" --memory 6144`. Write `investigations/INV-03-network-recon/report.md`.

---

## F. Detection and investigation summary
| Scenario | Network evidence | Host evidence | Detection | ATT&CK |
|---|---|---|---|---|
| S1 SYN scan | SYNs to many ports, RSTs | none (closed ports) | ET SCAN sigs, DET-012 | T1046 |
| S2 version scan | NSE HTTP probes, SSH banners | http.server log, sshd "did not receive identification" | ET SCAN Nmap sigs | T1046 |
| S3 HTTP probing | GET /.env, /wp-login.php | http.server 404s | sid 9000002 | T1595.003 (wordlist scanning) |
| S4 DNS | query, no answer | none | sid 9000003 | T1071.004 (indicator only) |
| S5 SSH burst | SYNs to 22, SSH handshakes | sshd preauth closes | sid 9000001, sshd rules | T1110 / T1046 |

**False positives:** vulnerability scanners and monitoring tools (allow-list by source IP *and* schedule); health checks hitting web paths; internal DNS for names that look odd but are legitimate.

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W5-01 | `screenshots/week-05/W5-01-suricata-in-wazuh.png` | IDS integrated with SIEM |
| W5-02 | `W5-02-det012-correlation.png` | Network correlation rule |
| W5-03 | `W5-03-network-host-correlation.png` | Network ↔ host correlation |
| W5-04 | `W5-04-wireshark-scan.png` | Packet-level scan analysis |
| W5-05 | `W5-05-wireshark-http.png` | HTTP metadata analysis |

## H. Deliverables
- `investigations/INV-03-network-recon/`: `correlation.md`, `pcap-analysis.md`, `timeline.md`, `report.md`
- `configs/suricata/local.rules` (tuned), `detections/wazuh/soc-lab-w5.xml`, `detections/docs/DET-012.md`
- Evidence: PCAP, EVE extract, alerts JSONL, Kali outputs, hashes
- (Optional) `investigations/PCAP-01/notes.md`

## I. Completion criteria
- [ ] `suricata -T` passes; Suricata alerts visible in Wazuh with `data.src_ip:192.168.56.30`
- [ ] Custom signatures 9000001–9000004 each fired at least once
- [ ] DET-012 fired on the scan
- [ ] PCAP hash recorded; tshark outputs saved; distinct scanned port count matches nmap output (± explained)
- [ ] Correlation table links ≥ 2 network events to host log lines by time and port
- [ ] Report includes "what the network could not show"
- [ ] Suricata disabled after the week; SOC-SIEM back to 6 GB

## J. Interview preparation
1. What does `HOME_NET` do, and what happens if it's wrong?
2. How does a SYN scan look in a PCAP, and why are there RSTs?
3. IDS vs IPS: why did you run IDS mode?
4. What is Community ID and why does it matter for correlation?
5. Your IDS fired an ET SCAN alert. How do you decide if it's a real threat or your vulnerability scanner?
6. What can network monitoring not see? How do you compensate?
7. Walk me through your custom Suricata signature. What are its FP risks?
8. What does `detection_filter` vs `threshold` do?
9. How did you prove a network alert and a host log line describe the same connection?
10. DNS query with no response: what could that mean in a real network?
