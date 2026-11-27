# Writing Evidence-Based Findings

Reports, interviews and AI outputs all fail the same way: an interpretation gets stated as a fact. Use these six labels in every report.

| Label | Definition | Must include | Example |
|---|---|---|---|
| **[FACT]** | Directly observed in evidence; another analyst looking at the same file would see the same thing | Evidence ID | [FACT] 12 `Failed password for jdoe` lines from 192.168.56.30 between 10:00:00 and 10:00:22 SAST (EV-02, lines 1–12). |
| **[INTERPRETATION]** | Your reasoning about what the facts mean | Confidence + the facts it rests on | [INTERPRETATION] The rate (~0.5 attempts/s) and sequential wordlist order indicate an automated tool rather than a human (high; EV-02, EV-07). |
| **[HYPOTHESIS]** | A possible explanation not yet tested | How you would test it | [HYPOTHESIS] The attacker may have tried other accounts before jdoe. Test: search `data.srcip:192.168.56.30` for 24 h before. |
| **[CONFIRMED WEAKNESS]** | A control gap proven by evidence | Evidence of the gap | [CONFIRMED WEAKNESS] SSH password authentication was enabled (`sshd -T` → `passwordauthentication yes`, EV-05). |
| **[RECOMMENDATION]** | Something that *should* be done | Owner / priority | [RECOMMENDATION] Disable password authentication on all SSH servers (High). |
| **[ACTION TAKEN]** | Something that *was* done | Time, who, evidence it happened | [ACTION TAKEN] 10:14 SAST: account locked with `usermod -L jdoe` (EV-06). |

## Rules
1. **No evidence, no fact.** If you can't point to a file and line, it's an interpretation or a hypothesis.
2. **Absence of evidence ≠ evidence of absence.** Write "No privilege-escalation events were observed in auth.log for the window (EV-03)", not "No privilege escalation occurred."
3. **State the scope of a negative.** Which sources did you check, and for what time window?
4. **Confidence levels:** *high* = several independent sources agree; *medium* = one good source; *low* = indirect or inferred.
5. **Never mix recommended and performed actions.** Reviewers and auditors look for exactly this.
6. **Times in one timezone** (SAST, UTC+2), and say when you converted from UTC.
7. **AI-assisted text** follows the same rules. If the assistant wrote it and you couldn't verify it, delete it.

## Weak vs strong
| Weak | Strong |
|---|---|
| "The attacker compromised the server." | "[FACT] A successful password login for `jdoe` from 192.168.56.30 at 10:00:24 (EV-02 L13). [INTERPRETATION] The test account was compromised by password guessing (high). [FACT] No root or sudo success was recorded for jdoe (EV-03)." |
| "PowerShell was malicious." | "[FACT] powershell.exe ran with `-Enc` from cmd.exe (EV-11); the decoded 4104 script block downloads a file from 192.168.56.10:8080 (EV-12). [INTERPRETATION] Consistent with a download cradle (T1105) (high)." |
