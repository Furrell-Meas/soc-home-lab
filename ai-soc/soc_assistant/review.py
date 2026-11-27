"""Interactive human review: accept / reject / correct each AI claim. Produces a review record."""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable

SECTIONS = ["facts", "interpretations", "iocs", "attack_techniques", "recommended_actions"]


def _describe(section: str, obj: dict[str, Any]) -> str:
    if section in ("facts", "interpretations"):
        return f"{obj.get('statement')}  [evidence: {', '.join(obj.get('evidence_ids', [])) or 'NONE'}]"
    if section == "iocs":
        return f"{obj.get('type')}: {obj.get('value')}  [evidence: {', '.join(obj.get('evidence_ids', []))}]"
    if section == "attack_techniques":
        return f"{obj.get('id')} {obj.get('name')} — {obj.get('rationale')}"
    return f"{obj.get('action_id')} → {obj.get('target')} ({obj.get('justification')})"


def run_review(analysis: dict[str, Any], validation: dict[str, Any], reviewer: str,
               ask: Callable[[str], str] = input, show: Callable[[str], None] = print) -> dict[str, Any]:
    decisions: dict[str, dict[str, Any]] = {}
    show(f"Validation: {'PASSED' if validation['passed'] else 'FAILED'} — {validation['errors']} errors, {validation['warnings']} warnings")
    for issue in validation["issues"]:
        show(f"  [{issue['severity']}] {issue['code']}: {issue['message']}")
    show("\nFor each item: a = accept, r = reject, e = edit (type correction), s = skip\n")

    def decide(key: str, text: str) -> None:
        while True:
            ans = ask(f"{key}: {text}\n  [a/r/e/s] > ").strip().lower()[:1]
            if ans in ("a", "r", "s"):
                if ans != "s":
                    decisions[key] = {"decision": "accept" if ans == "a" else "reject"}
                return
            if ans == "e":
                decisions[key] = {"decision": "edit", "correction": ask("  correction > ").strip()}
                return

    decide("verdict", f"verdict={analysis.get('verdict')} severity={analysis.get('severity')} confidence={analysis.get('verdict_confidence')}")
    for section in SECTIONS:
        for n, obj in enumerate(analysis.get(section, []) or []):
            decide(f"{section}[{n}]", _describe(section, obj))
    notes = ask("\nReviewer notes (one line, optional) > ").strip()
    counts = {k: sum(1 for d in decisions.values() if d["decision"] == k) for k in ("accept", "reject", "edit")}
    return {"reviewer": reviewer, "reviewed_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "decisions": decisions, "counts": counts, "notes": notes}
