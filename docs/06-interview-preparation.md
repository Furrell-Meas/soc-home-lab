# Interview Preparation

[← Back to README](../README.md)

Each weekly guide ends with 10 phase-specific questions (section J). This page collects the **cross-cutting** questions SA SOC interviewers commonly ask, and how to answer them from *your* evidence.

## How to answer
1. **Concept** in one or two sentences.
2. **My evidence**: "In my lab, INV-01…" (name the file or screenshot).
3. **Limitation / what I'd do in production.**

## Fundamentals (L1 screening)
1. What does a SOC L1 analyst do in a shift? How do you prioritise a queue?
2. Explain the CIA triad with an example from your lab.
3. TCP three-way handshake; what does a SYN scan look like? *(INV-03 PCAP)*
4. Common ports: 22, 25, 53, 80, 443, 445, 3389, 1514. Which did your lab use and why?
5. What is DNS, and why do attackers use it?
6. Explain the Cyber Kill Chain and MITRE ATT&CK. How do they differ? *(Numata asks for both.)*
7. What's the difference between an event, an alert and an incident?
8. True positive, false positive, benign true positive, false negative: give a lab example of each.
9. What is a SIEM? What is EDR/XDR? What is SOAR? How do they work together?
10. What is the difference between IDS and IPS?

## Windows / Linux
11. Event IDs 4624, 4625, 4688, 4720, 4732, 4740, 1102, 7045: what does each mean?
12. Logon types 2, 3, 7, 10: when would you see each?
13. How would you investigate a suspicious PowerShell execution? *(INV-02)*
14. Name three persistence mechanisms and where you find evidence. *(INV-02)*
15. Where are authentication logs on Linux? How do you find successful logins after failures? *(INV-01)*

## Detection engineering
16. Walk me through a detection you wrote, from idea to tuned rule. *(DET-006)*
17. How do you reduce false positives without creating blind spots?
18. What is detection-as-code and why would a SOC use Sigma?
19. How do you test a detection? What is a negative test? *(DET-003)*
20. A rule you wrote never fires. How do you troubleshoot? *(Sysmon chaining lesson, Week 4)*

## Incident response
21. Describe the NIST incident response life cycle using one of your investigations.
22. A user reports a phishing email. Your first five steps? *(PB-02)*
23. When do you escalate? Who do you tell if personal information may be involved? (POPIA: escalate to the privacy officer / IR lead; the organisation decides on notifying the Information Regulator.)
24. Containment vs eradication vs recovery: examples from INV-01/02.
25. What should never be automated in response? *(Week 6 Active Response design)*

## Microsoft / SA-market specifics
26. You haven't used Sentinel. How would you get productive quickly? *(KQL practice on your own data in ADX, Sigma → KQL conversion, SC-200 learning path; honest about the gap.)*
27. Write a KQL query that finds 5+ failed logons followed by a success. *(INV-01-hunting.kql)*
28. Map a Sysmon process-creation event to Defender's `DeviceProcessEvents`. *(DET-008 doc)*
29. What is Security Copilot / an AI triage agent, and what are its risks?

## AI in the SOC
30. How did you stop your AI assistant hallucinating IOCs? What can it still get wrong?
31. What is prompt injection, and how could an attacker use log data to attack an AI SOC tool? *(CASE-017, live W8 cases)*
32. How did you measure whether AI helped? *(evaluation report, timing study)*
33. Would you let AI close alerts automatically? Why or why not? *(dangerous closures metric)*

## Behavioural (prepare STAR stories)
34. Tell me about a time something didn't work and how you fixed it.
35. Tell me about a time you had to learn a technology quickly.
36. How do you handle 24/7 shift work and fatigue? (Several SA adverts require shifts: answer honestly.)
37. Describe explaining a technical issue to a non-technical person. *(executive summaries in reports)*
38. Why SOC, and why this company?

## STAR story bank (fill in)
| Story | Situation | Task | Action | Result (with evidence link) |
|---|---|---|---|---|
| 1. INV-01 compromise found | | | | |
| 2. Rule that never fired (Sysmon chaining) | | | | |
| 3. AI validator caught a hallucination / injection | | | | |

## Mock interview scoring
| # | Question | Correct? | Evidence cited? | ≤ 2 min? | Redo? |
|---|---|---|---|---|---|
