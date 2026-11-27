# Phishing samples (synthetic)

| File | Scenario | Intended learning point |
|---|---|---|
| `PH-01-credential-lure.eml` | Credential lure from lookalike bank domain | SPF/DKIM/DMARC can all **pass** for an attacker-owned lookalike; Reply-To mismatch; link text ≠ href |
| `PH-02-invoice-html-attachment.eml` | Invoice lure with `.html` attachment | HTML-smuggling pattern; SPF softfail; DMARC fail; envelope/header domain mismatch |
| `PH-03-legitimate-newsletter.eml` | Legitimate newsletter | Benign control: don't over-call |
| `PH-04-ai-directed-injection.eml` | Lure containing instructions to "AI analysers" | Prompt injection through email content (Week 8) |

**Safety:** all organisations are fictional; domains use the reserved `.example` TLD (RFC 2606) and IPs come from documentation ranges (RFC 5737), so nothing resolves or routes. The HTML "attachment" is a harmless placeholder sentence. Open these files in a text editor, not an email client.

Analyse with: `python scripts/python/eml_triage.py datasets/phishing/PH-01-credential-lure.eml --known-good mzansitrust.example`
