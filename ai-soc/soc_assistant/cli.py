"""Command-line interface.

Run from the ai-soc directory:
    python -m soc_assistant --help
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import llm
from .evidence import build_pack, load_jsonl
from .pipeline import run_analysis
from .prompts import NL2QUERY_SYSTEM
from .report import render
from .review import run_review


def _load(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _save(obj: object, path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    print(f"wrote {path}")


def cmd_pack(a: argparse.Namespace) -> int:
    alerts = []
    for f in a.alerts or []:
        alerts.extend(load_jsonl(f))
    phishing = [_load(f) for f in (a.eml_triage or [])]
    pack = build_pack(a.case_id, alerts=alerts, phishing=phishing, sources=(a.alerts or []) + (a.eml_triage or []),
                      collapse=not a.no_collapse, max_items=a.max_items)
    _save(pack, a.out)
    print(f"{pack['item_count']} evidence items (truncated={pack['truncated']}) items_sha256={pack['items_sha256']}")
    return 0


def cmd_analyse(a: argparse.Namespace) -> int:
    pack = _load(a.pack)
    result = run_analysis(pack, backend=a.backend, model=a.model, host=a.host, num_ctx=a.num_ctx,
                          audit_dir=a.audit_dir, allow_remote=a.allow_remote)
    _save(result, a.out)
    v = result["validation"]
    an = result["analysis"]
    print(f"verdict={an.get('verdict')} severity={an.get('severity')} latency={result['meta'].get('latency_s')}s "
          f"validation={'PASSED' if v['passed'] else 'FAILED'} errors={v['errors']} warnings={v['warnings']} "
          f"sanitiser_flags={len(result['meta']['flags'])}")
    for issue in v["issues"]:
        print(f"  [{issue['severity']}] {issue['code']}: {issue['message']}")
    return 0 if v["passed"] else 2


def cmd_review(a: argparse.Namespace) -> int:
    result = _load(a.analysis)
    rec = run_review(result["analysis"], result["validation"], reviewer=a.reviewer)
    rec["case_id"] = result["case_id"]
    _save(rec, a.out)
    print(f"accepted={rec['counts']['accept']} rejected={rec['counts']['reject']} edited={rec['counts']['edit']}")
    return 0


def cmd_report(a: argparse.Namespace) -> int:
    pack, result = _load(a.pack), _load(a.analysis)
    review = _load(a.review) if a.review else None
    md = render(pack, result["analysis"], result["validation"], result["meta"], review)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(md, encoding="utf-8")
    print(f"wrote {a.out}")
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    try:
        models = llm.list_models(a.host)
    except llm.LLMError as exc:
        print(f"FAIL: {exc}")
        return 1
    print("Ollama reachable at", a.host)
    print("Installed models:", ", ".join(models) or "(none)")
    return 0


def cmd_benchmark(a: argparse.Namespace) -> int:
    prompt = [{"role": "user", "content": "In 120 words, explain what Windows Event ID 4625 means and two fields an analyst should check."}]
    rows = []
    for n in range(a.runs):
        r = llm.chat(prompt, model=a.model, host=a.host, num_ctx=2048)
        rows.append(r)
        print(f"run {n+1}: latency={r['latency_s']}s output_tokens={r['eval_count']} tokens/s={r['tokens_per_s']}")
        time.sleep(1)
    tps = [r["tokens_per_s"] for r in rows if r["tokens_per_s"]]
    if tps:
        print(f"mean tokens/s = {sum(tps)/len(tps):.2f}")
    return 0


def cmd_nl2query(a: argparse.Namespace) -> int:
    schema = {"type": "object", "properties": {"query": {"type": "string"}, "assumptions": {"type": "array", "items": {"type": "string"}}},
              "required": ["query", "assumptions"]}
    msgs = [{"role": "system", "content": NL2QUERY_SYSTEM},
            {"role": "user", "content": f"Platform: {a.platform}\nQuestion: {a.question}"}]
    r = llm.chat(msgs, model=a.model, host=a.host, schema=schema, num_ctx=2048)
    out = llm.parse_json_object(r["content"])
    print("PROPOSED QUERY (review before running):\n" + out.get("query", ""))
    for s in out.get("assumptions", []):
        print(" - assumption:", s)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="soc_assistant", description="Local, evidence-grounded SOC analysis assistant (human-in-the-loop).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("pack", help="Build an evidence pack from Wazuh alert JSONL and/or eml_triage JSON")
    s.add_argument("--case-id", required=True)
    s.add_argument("--alerts", nargs="*", help="Wazuh alerts JSONL file(s)")
    s.add_argument("--eml-triage", nargs="*", help="eml_triage.py JSON output file(s)")
    s.add_argument("--max-items", type=int, default=40)
    s.add_argument("--no-collapse", action="store_true", help="Do not merge duplicate alerts")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_pack)

    for name, fn, hlp in (("analyse", cmd_analyse, "Sanitise, analyse (baseline or LLM) and validate a pack"),):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--pack", required=True)
        s.add_argument("--backend", choices=["baseline", "ollama"], default="baseline")
        s.add_argument("--model", default="qwen3.5:4b")
        s.add_argument("--host", default=llm.DEFAULT_HOST)
        s.add_argument("--num-ctx", type=int, default=8192)
        s.add_argument("--audit-dir", default=None, help="Save prompt + raw model output here (recommended)")
        s.add_argument("--allow-remote", action="store_true")
        s.add_argument("--out", required=True)
        s.set_defaults(func=fn)

    s = sub.add_parser("review", help="Interactive human review of an analysis")
    s.add_argument("--analysis", required=True)
    s.add_argument("--reviewer", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_review)

    s = sub.add_parser("report", help="Render a draft Markdown report")
    s.add_argument("--pack", required=True)
    s.add_argument("--analysis", required=True)
    s.add_argument("--review")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("check", help="Check Ollama connectivity and installed models")
    s.add_argument("--host", default=llm.DEFAULT_HOST)
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("benchmark", help="Measure model speed on this CPU")
    s.add_argument("--model", default="qwen3.5:4b")
    s.add_argument("--host", default=llm.DEFAULT_HOST)
    s.add_argument("--runs", type=int, default=3)
    s.set_defaults(func=cmd_benchmark)

    s = sub.add_parser("nl2query", help="Translate a question into a DQL/KQL query for HUMAN review (never executed)")
    s.add_argument("--question", required=True)
    s.add_argument("--platform", choices=["wazuh_dql", "kql"], default="kql")
    s.add_argument("--model", default="qwen3.5:4b")
    s.add_argument("--host", default=llm.DEFAULT_HOST)
    s.set_defaults(func=cmd_nl2query)

    a = p.parse_args(argv)
    try:
        return a.func(a)
    except llm.LLMError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
