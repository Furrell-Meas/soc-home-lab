# Sysmon configuration

This lab uses the community **SwiftOnSecurity sysmon-config** (`sysmonconfig-export.xml`), downloaded in Week 1 Step 17 from
`https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml`.
It is not copied into this repository: download it from the source and record its SHA-256 in your Week 1 notes.

| Item | Value (fill in) |
|---|---|
| Sysmon version (`Sysmon64.exe -?` banner) | |
| Sysmon64.exe SHA-256 | |
| Config source + commit date | |
| Config SHA-256 | |

Alternative: Olaf Hartong's **sysmon-modular**, which is more configurable and maps to ATT&CK, at the cost of more volume.
If you change config, reload with `Sysmon64.exe -c <config.xml>` and re-run the Week 1 Step 20 ingestion test.
