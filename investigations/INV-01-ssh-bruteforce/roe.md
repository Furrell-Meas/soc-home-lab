# Rules of Engagement — INV-01
- Authorised by: Furrell Meas (lab owner)
- Scope: 192.168.56.10 (SOC-SIEM) TCP/22 only, account `jdoe` only
- Source: 192.168.56.30 (KALI)
- Window: 2026-12-21 - 2026-12-21 SAST
- Method: hydra, 20-word list, max 4 parallel tasks
- Out of scope: any other host/port/account, DoS, internet
- Stop condition: credential found, or 15 minutes elapsed
- Rollback: delete jdoe, restore sshd_config from backup
