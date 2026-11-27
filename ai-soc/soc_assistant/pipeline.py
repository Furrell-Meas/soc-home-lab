"""End-to-end analysis pipeline shared by the CLI and the evaluation harness."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from . import baseline, llm
from .attack import allowed_action_ids
from .prompts import OUTPUT_SCHEMA, build_messages
from .sanitize import sanitise_pack
from .validate import validate


def run_analysis(pack: dict[str, Any], backend: str = "baseline", model: str = "qwen3.5:4b",
                 host: str = llm.DEFAULT_HOST, num_ctx: int = 8192, audit_dir: str | Path | None = None,
                 allow_remote: bool = False) -> dict[str, Any]:
    clean_pack, flags, stats = sanitise_pack(pack)
    meta: dict[str, Any] = {
        "backend": backend, "model": model if backend == "ollama" else None,
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "flags": flags, "sanitiser_stats": stats, "items_sha256": pack.get("items_sha256"),
    }
    raw_output = None
    if backend == "baseline":
        analysis = baseline.analyse(clean_pack, flags)
        meta["latency_s"] = 0.0
    elif backend == "ollama":
        messages, nonce = build_messages(clean_pack, flags, allowed_action_ids())
        meta["boundary_nonce"] = nonce
        resp = llm.chat(messages, model=model, schema=OUTPUT_SCHEMA, host=host, num_ctx=num_ctx, allow_remote=allow_remote)
        raw_output = resp["content"]
        meta.update({k: resp[k] for k in ("latency_s", "prompt_eval_count", "eval_count", "tokens_per_s")})
        meta["model"] = resp.get("model", model)
        try:
            analysis = llm.parse_json_object(raw_output)
            meta["schema_parse_ok"] = True
        except (ValueError, json.JSONDecodeError) as exc:
            meta["schema_parse_ok"] = False
            meta["parse_error"] = str(exc)
            analysis = {"summary": "MODEL OUTPUT COULD NOT BE PARSED", "verdict": "needs_more_evidence",
                        "verdict_confidence": "low", "severity": "medium", "facts": [], "interpretations": [], "iocs": [],
                        "attack_techniques": [], "missing_evidence": ["Re-run analysis; model output invalid"],
                        "suggested_queries": [], "recommended_actions": [], "injection_suspected": bool(flags),
                        "injection_notes": "parse failure"}
        if audit_dir:
            p = Path(audit_dir)
            p.mkdir(parents=True, exist_ok=True)
            stamp = dt.datetime.now().strftime("%Y%m%dT%H%M%S")
            (p / f"{pack['case_id']}-{stamp}-prompt.json").write_text(json.dumps(messages, indent=1, ensure_ascii=False), encoding="utf-8")
            (p / f"{pack['case_id']}-{stamp}-raw-output.txt").write_text(raw_output or "", encoding="utf-8")
    else:
        raise ValueError(f"unknown backend '{backend}'")
    validation = validate(analysis, pack, flags)
    return {"case_id": pack["case_id"], "analysis": analysis, "validation": validation, "meta": meta}
