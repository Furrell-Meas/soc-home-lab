# Screenshot & Evidence Checklist

## Naming and storage
- Screenshots: `screenshots/week-0X/WX-NN-short-description.png` (IDs as listed in each weekly guide, section G).
- Raw evidence: `evidence/raw/<CASE>/` (git-ignored). Hashes: `evidence/hashes/<CASE>-sha256.txt` (committed). Sanitised excerpts: `evidence/sanitised/<CASE>/` (committed).
- PNG only, full window, readable at 100% zoom. Use Windows **Snipping Tool** (`Win+Shift+S`) and save. No phone photos.

## Every screenshot must show
- [ ] The **query or command** that produced the result
- [ ] The **time range / timestamp**
- [ ] The **host / agent name** (or hostname in the shell prompt)
- [ ] The **key field** that proves the point (rule.id, srcip, eventID …), expanded if needed
- [ ] Nothing sensitive: passwords, API tokens, your real Windows username, personal tabs, home Wi-Fi details → crop or blur

## Before committing (per week)
- [ ] All screenshot IDs in the guide's section G exist with the exact filenames
- [ ] Each screenshot is referenced from a report, DET doc or the README (no orphan images)
- [ ] Raw evidence hashed **on arrival** at the host; hash file updated
- [ ] Sanitised copies have usernames/hostnames replaced where needed
- [ ] `git status` shows no files under `evidence/raw/`
- [ ] Large files (> 20 MB, e.g. PCAPs) are not committed; their hashes are

## Evidence integrity log (append one line per file)
```text
<SHA-256>  <filename>  collected <YYYY-MM-DD HH:MM SAST>  from <host:path>  by <name>  method <scp/wevtutil/...>
```

## Master screenshot index
| Week | IDs | Count | Done |
|---|---|---|---|
| 1 | W1-01 … W1-10 | 10 | ⬜ |
| 2 | W2-01 … W2-06 | 6 | ⬜ |
| 3 | W3-01 … W3-06 | 6 | ⬜ |
| 4 | W4-01 … W4-05 | 5 | ⬜ |
| 5 | W5-01 … W5-05 | 5 | ⬜ |
| 6 | W6-01 … W6-04 | 4 | ⬜ |
| 7 | W7-01 … W7-06 | 6 | ⬜ |
| 8 | W8-01 … W8-05 | 5 | ⬜ |
