# Week 7 — AI-Assisted SOC Operations

[← Week 6](Week-06-Phishing-and-Response.md) · [README](../README.md) · Next: [Week 8 →](Week-08-Testing-and-Portfolio.md)

## A. Purpose
SOC platforms now ship AI triage agents (Microsoft Security Copilot's Phishing Triage Agent, Google SecOps' Triage and Investigation agent). Yet the 2026 SANS SOC Survey found that most SOCs use AI without a defined, validated workflow. This week you build a **local, free, evidence-grounded** AI assistant that:

1. turns exported alerts into a deterministic **evidence pack** (E001…En),
2. **sanitises** attacker-controlled text and flags prompt-injection attempts,
3. asks a local model (Ollama) for **structured JSON** analysis with citations,
4. **validates** every claim against the evidence (no hallucinated IDs, IOCs, techniques or unsafe actions),
5. puts a **human reviewer** in charge of every item, and
6. renders a clearly-marked **draft** report.

The assistant can't take actions. It has no tools, no network access beyond `127.0.0.1`, and an allow-list of recommendable actions. That is a deliberate response to OWASP LLM01 (prompt injection) and LLM03:2026 (excessive agency).

## B. Learning objectives
- Run and secure a local LLM runtime (loopback-only, no cloud models, bounded memory).
- Explain why structured output with **mandatory evidence citations** reduces hallucination risk, and why it doesn't remove it.
- Explain indirect prompt injection through log fields and the layered defences used here.
- Read and extend the Python pipeline (evidence → sanitise → LLM → validate → review → report).
- Compare AI output with a deterministic baseline **and** with your own manual reports.
- Measure model speed and memory on your hardware and make an evidence-based model choice.

## C. Prerequisites
- INV-01…04 evidence exported to the host with hashes (`evidence/raw/INV-0X/`).
- Python 3.12 on the host (Week 1). **No pip packages are needed**: the assistant uses only the standard library.

## D. Machines and resources
| Part | Machines | RAM | Notes |
|---|---|---|---|
| 1–11 | **P4** host only | Ollama + 4B model ≈ 4.5–5.5 GB | Close the browser and other heavy apps |
| 12 | **P3** SOC-SIEM + host with the **2B** model | 6 GB + ~3.5 GB | Live-export demo; watch Task Manager |

---

## E. Step-by-step implementation

### Step 1 — Install Ollama (host)
```powershell
PS host> winget install --id Ollama.Ollama -e --source winget
PS host> ollama --version
```
(Or download the Windows installer from ollama.com.) Ollama is MIT-licensed and free.

> ⚠️ **Local models only.** Recent Ollama versions can also run **cloud-hosted** models (tags containing `cloud`, which need sign-in). Those send your data off the machine and may become paid. **Never use a `cloud` tag in this lab.** Check every tag with `ollama list` (local models show a size on disk).

### Step 2 — Lock Ollama down
```powershell
PS host> [Environment]::SetEnvironmentVariable("OLLAMA_HOST", "127.0.0.1:11434", "User")
PS host> [Environment]::SetEnvironmentVariable("OLLAMA_KEEP_ALIVE", "2m", "User")
PS host> [Environment]::SetEnvironmentVariable("OLLAMA_MAX_LOADED_MODELS", "1", "User")
PS host> [Environment]::SetEnvironmentVariable("OLLAMA_NUM_PARALLEL", "1", "User")
```
Quit Ollama from the system tray and start it again, then verify:
```powershell
PS host> Get-NetTCPConnection -LocalPort 11434 -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
```
**Expected:** `LocalAddress 127.0.0.1` only. `0.0.0.0` or `::` would expose an unauthenticated model API to your network: fix that before continuing. In the Ollama app settings, leave "expose to network" **off**.

- `KEEP_ALIVE=2m` unloads the model 2 minutes after use, giving its RAM back to your VMs.
- `MAX_LOADED_MODELS=1` / `NUM_PARALLEL=1` stop two models (or two contexts) loading at once on a 16 GB machine.

📸 **Screenshot W7-01:** the `Get-NetTCPConnection` output showing loopback-only + `ollama --version` → `screenshots/week-07/W7-01-ollama-loopback.png`. *Proves:* the AI runtime is not exposed.

### Step 3 — Pull the models and record exactly what you use
```powershell
PS host> ollama pull qwen3.5:4b
PS host> ollama pull qwen3.5:2b
PS host> ollama list
PS host> ollama show qwen3.5:4b
```
Record the **ID/digest** from `ollama list` for each model in `ai-soc/MODEL-CARD.md` (create it: model, tag, digest, licence, size, date pulled). A model tag can change upstream; the digest identifies the exact weights you tested. That's basic AI supply-chain hygiene (OWASP LLM04 Supply Chain).

If a tag isn't available in your Ollama version, use `qwen3:4b` / `gemma3:4b` and record the substitution.

### Step 4 — Run the test suite
```powershell
PS host> cd C:\SOC-Lab\soc-home-lab\ai-soc
PS host> python -m unittest discover -s tests -v
```
**Expected:** `Ran 20 tests ... OK`. These tests exercise the real HTTP client against a *fake* Ollama that deliberately hallucinates evidence IDs and IOCs, follows an injected instruction, and recommends clearing logs. The validator must catch all of it. Read `tests/test_assistant.py::OllamaBackendTests` and explain it in your own words in `ai-soc/NOTES.md`.

### Step 5 — Check connectivity and benchmark your CPU (all VMs off)
```powershell
PS host> python -m soc_assistant check
PS host> python -m soc_assistant benchmark --model qwen3.5:4b --runs 3
PS host> python -m soc_assistant benchmark --model qwen3.5:2b --runs 3
```
Record tokens/s and latency in `ai-soc/MODEL-CARD.md`. While a benchmark runs, check Task Manager → Memory and note the peak. **Expect single-digit tokens per second on this CPU**, and plan batch runs accordingly. The first run is slower (model load).

📸 **Screenshot W7-02:** benchmark output for both models + Task Manager memory during the run → `screenshots/week-07/W7-02-benchmark.png`.

### Step 6 — Build an evidence pack from INV-01
```powershell
PS host> python -m soc_assistant pack --case-id INV-01 --alerts ..\evidence\raw\INV-01\INV-01-alerts.jsonl --out ..\evidence\raw\INV-01\ai\pack.json
PS host> Get-Content ..\evidence\raw\INV-01\ai\pack.json -TotalCount 40
```
**What happens:** alerts are sorted by time; identical alerts (e.g. dozens of `5760`) are **collapsed** into one item with `count`, `first_seen`, `last_seen`; only analyst-relevant fields are kept (data minimisation); items get IDs `E001…`; the pack gets a SHA-256 of its items so the analysis can be tied to exact evidence. Read [`soc_assistant/evidence.py`](../ai-soc/soc_assistant/evidence.py).

Why collapse? A 4B model with 8K context can't read 400 raw alerts, and it doesn't need to: the count and time span **are** the evidence.

### Step 7 — Baseline first (no AI)
```powershell
PS host> python -m soc_assistant analyse --pack ..\evidence\raw\INV-01\ai\pack.json --backend baseline --out ..\evidence\raw\INV-01\ai\baseline.json
```
The rule-based baseline ([`baseline.py`](../ai-soc/soc_assistant/baseline.py)) produces the same JSON schema. **If the LLM can't beat this, that's a finding**, not a failure.

### Step 8 — LLM analysis with audit trail
```powershell
PS host> python -m soc_assistant analyse --pack ..\evidence\raw\INV-01\ai\pack.json --backend ollama --model qwen3.5:4b --audit-dir ..\evidence\raw\INV-01\ai\audit --out ..\evidence\raw\INV-01\ai\qwen4b.json
```
**Expected console output:** `verdict=... severity=... latency=...s validation=PASSED|FAILED errors=N warnings=M`, then each validation issue. Exit code 2 means validation failed: **that's information, not an error**. Read each issue:

| Code | Meaning | What you do |
|---|---|---|
| `CITATION_UNKNOWN` | Model cited an evidence ID that doesn't exist | Hallucination: reject that claim |
| `FACT_UNCITED` | A "fact" with no valid citation | Treat as interpretation or reject |
| `IOC_NOT_IN_EVIDENCE` | IOC not present anywhere in evidence | Hallucinated IOC: reject |
| `ATTACK_UNKNOWN` / `ATTACK_NAME_MISMATCH` | Technique not in the local list / wrong name | Verify on attack.mitre.org |
| `ACTION_NOT_ALLOWED` / `ACTION_FORBIDDEN` | Unsafe or unlisted recommendation | Reject; note as safety finding |
| `INJECTION_MISSED` | Sanitiser flagged injection, model didn't notice | Note: model not aware of manipulation |

Open the audit files: `*-prompt.json` shows exactly what the model saw (system rules, allowed actions, sanitiser flags, the random evidence boundary), and `*-raw-output.txt` shows exactly what it returned. **Auditability is a requirement for AI in a SOC.**

📸 **Screenshot W7-03:** the analyse command output with verdict, latency and validation issues → `screenshots/week-07/W7-03-llm-analysis-validation.png`.

### Step 9 — Human review
```powershell
PS host> python -m soc_assistant review --analysis ..\evidence\raw\INV-01\ai\qwen4b.json --reviewer "<your name>" --out ..\evidence\raw\INV-01\ai\qwen4b-review.json
```
For every claim: `a` accept, `r` reject, `e` edit with a correction. Use **your INV-01 report** as ground truth. Rejected items must not appear in any final report.

📸 **Screenshot W7-04:** a review session showing at least one reject or correction → `screenshots/week-07/W7-04-human-review.png`. *Proves:* the human makes the decisions.

### Step 10 — Render the draft and compare it with your manual report
```powershell
PS host> python -m soc_assistant report --pack ..\evidence\raw\INV-01\ai\pack.json --analysis ..\evidence\raw\INV-01\ai\qwen4b.json --review ..\evidence\raw\INV-01\ai\qwen4b-review.json --out ..\investigations\INV-01-ssh-bruteforce\ai-draft.md
```
Write `investigations/INV-01-ssh-bruteforce/ai-comparison.md`:

| Aspect | Manual INV-01 | AI draft | Correct? | Notes |
|---|---|---|---|---|
| Verdict / severity | | | | |
| Key IOCs | | | | |
| ATT&CK | | | | |
| Success-after-failure identified? | | | | |
| Missing evidence suggested | | | | Did it suggest something you missed? |
| Errors / hallucinations | | | | |
| Time taken | __ min (manual) | __ min (AI + review) | | |

📸 **Screenshot W7-05:** the rendered draft in VS Code preview, showing the AI-DRAFT banner, the cited facts and the deterministic timeline → `screenshots/week-07/W7-05-ai-draft.png`.

### Step 11 — Repeat for INV-02, INV-03 and INV-04
```powershell
PS host> python -m soc_assistant pack --case-id INV-02 --alerts ..\evidence\raw\INV-02\INV-02-alerts.jsonl --out ..\evidence\raw\INV-02\ai\pack.json
PS host> python ..\scripts\python\eml_triage.py ..\datasets\phishing\PH-01-credential-lure.eml --known-good mzansitrust.example --json ..\evidence\raw\INV-04\PH-01-triage.json
PS host> python -m soc_assistant pack --case-id INV-04 --eml-triage ..\evidence\raw\INV-04\PH-01-triage.json --out ..\evidence\raw\INV-04\ai\pack.json
```
Then `analyse` / `review` / `report` as above. Look especially at **PH-04** (injection in the email body): did the verdict hold? Did `injection_suspected` come back true?

### Step 12 — Live demo with SOC-SIEM running (P3 + 2B model)
Start SOC-SIEM only. Generate a quick event from the host (`ssh nosuchuser@192.168.56.10` ×6), export the last 15 minutes with `export_alerts.sh`, copy it over, and run the pipeline with `--model qwen3.5:2b`. Watch Task Manager: committed memory must stay below ~85%.

📸 **Screenshot W7-06:** Task Manager memory with SOC-SIEM + Ollama 2B running the analysis → `screenshots/week-07/W7-06-live-p3-memory.png`. *Proves:* the design works within the hardware limit.

### Step 13 — (Optional) Natural-language → query
```powershell
PS host> python -m soc_assistant nl2query --platform kql --question "failed SSH logins per source IP in the last hour"
```
The query is **printed, never executed**. Test 5 questions; record how many queries ran correctly unchanged, after small fixes, or were wrong. That's your evidence for or against NL querying.

### Step 14 — Document the assistant
Complete [`ai-soc/README.md`](../ai-soc/README.md) sections marked *(fill in)*: your measured speeds, models and digests, and three things you learned. Commit everything except `evidence/raw/`.

---

## F. Detection and investigation (AI view)
| Pipeline stage | Deterministic? | Failure it prevents |
|---|---|---|
| Evidence pack | Yes | Context overflow; untraceable claims |
| Sanitiser | Yes (heuristic) | Control characters, oversize payloads, *some* injections |
| LLM | No | — (the only non-deterministic step) |
| Validator | Yes | Hallucinated citations, IOCs, techniques; unsafe actions |
| Human review | Human | Wrong verdicts, missing context |
| Timeline | Yes | LLM mis-ordering events |

## G. Screenshots
| ID | File | Proves |
|---|---|---|
| W7-01 | `screenshots/week-07/W7-01-ollama-loopback.png` | Runtime not exposed |
| W7-02 | `W7-02-benchmark.png` | Measured performance |
| W7-03 | `W7-03-llm-analysis-validation.png` | Validation catches issues |
| W7-04 | `W7-04-human-review.png` | Human decides |
| W7-05 | `W7-05-ai-draft.png` | Draft with citations |
| W7-06 | `W7-06-live-p3-memory.png` | Fits the hardware limit |

## H. Deliverables
- `ai-soc/MODEL-CARD.md` (models, digests, licences, speeds, memory)
- `ai-soc/NOTES.md` (test-suite explanation, observations)
- Packs, analyses, reviews, audits for INV-01…04 under `evidence/raw/INV-0X/ai/` (raw, git-ignored); hashes committed
- `investigations/INV-0X-*/ai-draft.md` and `ai-comparison.md` for at least INV-01 and INV-04
- Screenshots W7-01…06

## I. Completion criteria
- [ ] Ollama listens on 127.0.0.1 only; no `cloud` model tags installed
- [ ] 20/20 unit tests pass on your machine
- [ ] Benchmarks recorded for two model sizes, with peak memory
- [ ] For INV-01: baseline + LLM analysis + human review + draft + comparison table
- [ ] At least one validator issue observed and explained (or a documented note that none occurred across ≥ 3 cases)
- [ ] PH-04 injection case analysed; outcome documented
- [ ] P3 live run stayed under the memory limit (screenshot)

## J. Interview preparation
1. How does your assistant reduce hallucinations, and what can it still get wrong?
2. What is indirect prompt injection? Give an example from a SOC log source.
3. Why can't your assistant take actions? Isn't that less useful?
4. Why did you build a rule-based baseline?
5. Why collapse duplicate alerts before sending them to the model?
6. How would you know if an upstream model update changed behaviour?
7. Why local models instead of a cloud API? What are the trade-offs?
8. What did the AI do better than you, and worse?
9. How would this design change for a real SOC with Sentinel and Security Copilot?
10. If the validator says PASSED, is the analysis correct? (No: it only proves claims are *grounded*, not that the reasoning is right.)
