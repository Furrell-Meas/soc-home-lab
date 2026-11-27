# Evidence

| Folder | Committed? | Contents |
|---|---|---|
| `raw/<CASE>/` | **No** (git-ignored) | Original exports: alerts JSONL, EVTX, PCAP, tool output, AI packs/audits. Never edited. |
| `hashes/<CASE>-sha256.txt` | Yes | SHA-256 of every raw file, recorded on arrival at the host. Proves integrity. |
| `sanitised/<CASE>/` | Yes | Small excerpts safe to publish: lab IPs only, test accounts only, no real usernames or hostnames. |

**Rules:** hash on arrival · analyse copies, not originals · sanitise before publishing · every report claim maps to an evidence ID.

Hash a folder (PowerShell, on the host):
```powershell
Get-FileHash .\evidence\raw\INV-01\* -Algorithm SHA256 | ForEach-Object { "$($_.Hash)  $(Split-Path $_.Path -Leaf)" } | Add-Content .\evidence\hashes\INV-01-sha256.txt
```
