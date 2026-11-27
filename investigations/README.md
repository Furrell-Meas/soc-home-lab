# Investigations

Each investigation follows **Simulation → Detection → Triage → Investigation → Evidence Correlation → Root-Cause Assessment → Response → Validation → Reporting**, using the [incident report template](../templates/incident-report-template.md).

| Case | Scenario | Week | Status | Report |
|---|---|---|---|---|
| INV-01 | SSH password guessing → successful login (+ Windows lockout variant) | 3 | ⬜ Planned | `INV-01-ssh-bruteforce/report.md` (created in Week 3) |
| INV-02 | Encoded PowerShell, discovery, masquerading, scheduled task + Run key persistence | 4 | ⬜ Planned | `INV-02-endpoint-execution/report.md` (created in Week 4) |
| INV-03 | Network reconnaissance: scan, HTTP probing, DNS IOC (Suricata + PCAP) | 5 | ⬜ Planned | `INV-03-network-recon/report.md` (created in Week 5) |
| INV-04 | Credential-phishing campaign: header analysis, IOC operationalisation | 6 | ⬜ Planned | `INV-04-phishing/report.md` (created in Week 6) |

Alert triage records live in [`triage/`](triage/). Change the status to ✅ and link the report **only** when the report is complete.
