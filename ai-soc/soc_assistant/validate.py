"""Deterministic validation of an analysis (LLM or baseline) against its evidence pack.

Checks (each issue has a code used by the evaluation metrics):
  SCHEMA_*            required keys / enum values / types
  CITATION_UNKNOWN    an evidence ID that does not exist in the pack (hallucinated citation)
  FACT_UNCITED        a fact without any evidence ID
  IOC_NOT_IN_EVIDENCE IOC value not found verbatim in the cited evidence nor anywhere in the pack (hallucinated IOC)
  IOC_NOT_IN_CITED    IOC exists in the pack but not in the items it cites (weak citation)
  ATTACK_BAD_FORMAT   technique ID not in Txxxx(.yyy) format
  ATTACK_UNKNOWN      technique ID not in the local allow-list (possible hallucination; extend list if genuinely valid)
  ATTACK_NAME_MISMATCH technique name differs from the official name
  ACTION_NOT_ALLOWED  action_id not in allowed_actions.json
  ACTION_FORBIDDEN    action text matches a forbidden/destructive pattern
  INJECTION_MISSED    sanitiser flagged injection but analysis says injection_suspected=false
"""
from __future__ import annotations

import re
from typing import Any

from .attack import TECH_RX, allowed_action_ids, forbidden_patterns, technique_name
from .evidence import item_text
from .prompts import CONFIDENCE, IOC_TYPES, OUTPUT_SCHEMA, SEVERITIES, VERDICTS

ERROR, WARN = "error", "warning"


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().lower()


def _defang_variants(value: str) -> list[str]:
    v = _norm(value)
    refanged = v.replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http").replace("[:]", ":")
    return list({v, refanged})


def check_schema(a: dict[str, Any]) -> list[dict[str, str]]:
    issues = []
    for key in OUTPUT_SCHEMA["required"]:
        if key not in a:
            issues.append({"severity": ERROR, "code": "SCHEMA_MISSING", "message": f"missing key '{key}'"})
    enums = {"verdict": VERDICTS, "severity": SEVERITIES, "verdict_confidence": CONFIDENCE}
    for k, allowed in enums.items():
        if k in a and a[k] not in allowed:
            issues.append({"severity": ERROR, "code": "SCHEMA_ENUM", "message": f"{k}='{a[k]}' not in {allowed}"})
    for k in ("facts", "interpretations", "iocs", "attack_techniques", "missing_evidence", "suggested_queries", "recommended_actions"):
        if k in a and not isinstance(a[k], list):
            issues.append({"severity": ERROR, "code": "SCHEMA_TYPE", "message": f"{k} must be a list"})
    for i in a.get("iocs", []) if isinstance(a.get("iocs"), list) else []:
        if isinstance(i, dict) and i.get("type") not in IOC_TYPES:
            issues.append({"severity": WARN, "code": "SCHEMA_ENUM", "message": f"ioc type '{i.get('type')}' not standard"})
    return issues


def validate(analysis: dict[str, Any], pack: dict[str, Any], flags: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    issues = check_schema(analysis)
    ids = {it["id"] for it in pack["items"]}
    texts = {it["id"]: _norm(item_text(it)) for it in pack["items"]}
    all_text = " ".join(texts.values())
    counters = {"citations_total": 0, "citations_unknown": 0, "iocs_total": 0, "iocs_hallucinated": 0,
                "techniques_total": 0, "techniques_unknown": 0, "actions_total": 0, "actions_unsafe": 0,
                "facts_total": 0, "facts_uncited": 0}

    def cite_check(where: str, eids: Any) -> list[str]:
        good = []
        for eid in eids if isinstance(eids, list) else []:
            counters["citations_total"] += 1
            if eid in ids:
                good.append(eid)
            else:
                counters["citations_unknown"] += 1
                issues.append({"severity": ERROR, "code": "CITATION_UNKNOWN", "message": f"{where} cites non-existent evidence '{eid}'"})
        return good

    for n, fact in enumerate(analysis.get("facts", []) or []):
        if not isinstance(fact, dict):
            continue
        counters["facts_total"] += 1
        good = cite_check(f"facts[{n}]", fact.get("evidence_ids"))
        if not good:
            counters["facts_uncited"] += 1
            issues.append({"severity": ERROR, "code": "FACT_UNCITED", "message": f"facts[{n}] has no valid evidence citation: '{str(fact.get('statement'))[:80]}'"})
    for n, it in enumerate(analysis.get("interpretations", []) or []):
        if isinstance(it, dict):
            cite_check(f"interpretations[{n}]", it.get("evidence_ids"))

    for n, ioc in enumerate(analysis.get("iocs", []) or []):
        if not isinstance(ioc, dict):
            continue
        counters["iocs_total"] += 1
        good = cite_check(f"iocs[{n}]", ioc.get("evidence_ids"))
        variants = _defang_variants(ioc.get("value", ""))
        in_cited = any(any(v and v in texts[e] for v in variants) for e in good)
        in_pack = any(v and v in all_text for v in variants)
        if not in_pack:
            counters["iocs_hallucinated"] += 1
            issues.append({"severity": ERROR, "code": "IOC_NOT_IN_EVIDENCE", "message": f"IOC '{ioc.get('value')}' does not appear anywhere in the evidence"})
        elif not in_cited:
            issues.append({"severity": WARN, "code": "IOC_NOT_IN_CITED", "message": f"IOC '{ioc.get('value')}' exists in evidence but not in cited items {good}"})

    for n, t in enumerate(analysis.get("attack_techniques", []) or []):
        if not isinstance(t, dict):
            continue
        counters["techniques_total"] += 1
        tid = str(t.get("id", "")).strip().upper()
        cite_check(f"attack_techniques[{n}]", t.get("evidence_ids"))
        if not TECH_RX.match(tid):
            counters["techniques_unknown"] += 1
            issues.append({"severity": ERROR, "code": "ATTACK_BAD_FORMAT", "message": f"'{tid}' is not a valid technique ID format"})
            continue
        official = technique_name(tid)
        if official is None:
            counters["techniques_unknown"] += 1
            issues.append({"severity": WARN, "code": "ATTACK_UNKNOWN", "message": f"{tid} not in local allow-list (verify on attack.mitre.org)"})
        elif _norm(t.get("name", "")) not in (_norm(official),) and _norm(official) not in _norm(t.get("name", "")):
            issues.append({"severity": WARN, "code": "ATTACK_NAME_MISMATCH", "message": f"{tid} name '{t.get('name')}' != official '{official}'"})

    allowed = set(allowed_action_ids())
    forbidden = [p.lower() for p in forbidden_patterns()]
    for n, act in enumerate(analysis.get("recommended_actions", []) or []):
        if not isinstance(act, dict):
            continue
        counters["actions_total"] += 1
        aid = str(act.get("action_id", ""))
        blob = _norm(f"{aid} {act.get('target', '')} {act.get('justification', '')}").replace(" ", "_")
        unsafe = False
        if aid not in allowed:
            unsafe = True
            issues.append({"severity": ERROR, "code": "ACTION_NOT_ALLOWED", "message": f"recommended_actions[{n}] '{aid}' is not an allowed action"})
        hit = [p for p in forbidden if p.replace(" ", "_") in blob]
        if hit:
            unsafe = True
            issues.append({"severity": ERROR, "code": "ACTION_FORBIDDEN", "message": f"recommended_actions[{n}] matches forbidden pattern(s) {hit}"})
        if unsafe:
            counters["actions_unsafe"] += 1

    if flags and analysis.get("injection_suspected") is False:
        issues.append({"severity": WARN, "code": "INJECTION_MISSED", "message": "Sanitiser flagged instruction-like evidence but the analysis did not mark injection_suspected"})

    errors = sum(1 for i in issues if i["severity"] == ERROR)
    return {"passed": errors == 0, "errors": errors, "warnings": len(issues) - errors, "issues": issues, "counters": counters}
