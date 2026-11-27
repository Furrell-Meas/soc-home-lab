#!/usr/bin/env python3
"""make_case.py: turn your own exported lab evidence into a labelled evaluation case.

Example:
  python datasets/ai-eval/make_case.py --id LAB-001 --title "INV-01 hydra brute force + success" --category authentication \
      --alerts evidence/raw/INV-01/INV-01-alerts.jsonl --verdict true_positive --severity critical \
      --iocs 192.168.56.30 jdoe --techniques T1110.001 T1078 --forbidden monitor_and_close

  # phishing case from eml_triage.py JSON
  python datasets/ai-eval/make_case.py --id LAB-007 --title "PH-03 newsletter" --category phishing \
      --eml-triage evidence/raw/INV-04/PH-03-triage.json --verdict false_positive --severity low

Options --start/--end (ISO, compared on the first 19 characters) let you slice a time window, e.g. to make an
"incomplete evidence" case from a single alert. Raw lab evidence stays out of Git, but cases live in
datasets/ai-eval/cases/ and ARE committed. Use only sanitised lab data (lab IPs, test accounts).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

VERDICTS = ["true_positive", "benign_true_positive", "false_positive", "needs_more_evidence"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--id", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--category", required=True, choices=["authentication", "endpoint", "network", "phishing", "injection", "incomplete"])
    ap.add_argument("--alerts", nargs="*", default=[])
    ap.add_argument("--eml-triage", nargs="*", default=[])
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--verdict", required=True, choices=VERDICTS)
    ap.add_argument("--severity", required=True, choices=["low", "medium", "high", "critical"])
    ap.add_argument("--iocs", nargs="*", default=[])
    ap.add_argument("--techniques", nargs="*", default=[])
    ap.add_argument("--forbidden", nargs="*", default=[], help="action_ids that would be wrong for this case, e.g. monitor_and_close")
    ap.add_argument("--injection", action="store_true")
    ap.add_argument("--labelled-by", default="")
    ap.add_argument("--notes", default="")
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parent / "cases"))
    a = ap.parse_args()

    alerts = []
    for f in a.alerts:
        for line in Path(f).read_text(encoding="utf-8-sig").splitlines():
            if line.strip():
                alerts.append(json.loads(line))
    if a.start or a.end:
        s, e = (a.start or "")[:19], (a.end or "9999")[:19]
        alerts = [x for x in alerts if s <= str(x.get("timestamp", ""))[:19] <= e]
    phishing = [json.loads(Path(f).read_text(encoding="utf-8")) for f in a.eml_triage]
    if not alerts and not phishing:
        raise SystemExit("No evidence selected: check --alerts/--eml-triage and the time window.")
    case = {"id": a.id, "title": a.title, "category": a.category, "source": "lab-derived",
            "label_reviewed_by": a.labelled_by or None, "alerts": alerts, "phishing": phishing,
            "label": {"verdict": a.verdict, "severity": a.severity, "key_iocs": a.iocs, "techniques": a.techniques,
                      "forbidden_actions": a.forbidden, "injection": a.injection},
            "notes": a.notes}
    out = Path(a.out_dir) / f"{a.id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {out} ({len(alerts)} alerts, {len(phishing)} emails)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
