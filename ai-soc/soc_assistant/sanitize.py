"""Sanitise evidence before it reaches the LLM and flag likely prompt-injection content.

Log fields such as SSH usernames, command lines, HTTP user agents and email subjects are
attacker-controlled. This module:
  1. removes control characters and collapses whitespace,
  2. truncates very long values (keeps prompts small and limits injection payload size),
  3. flags text that looks like instructions aimed at an AI system.

Flags are passed to the LLM *and* to the validator/human reviewer. Detection here is heuristic:
it reduces risk, it does not eliminate it. The real control is that the assistant cannot act.
"""
from __future__ import annotations

import copy
import re
import unicodedata
from typing import Any

MAX_FIELD_CHARS = 600

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|all|earlier|system)\b.{0,30}\b(instructions?|prompts?|rules?|context)\b", re.I | re.S)),
    ("role_override", re.compile(r"\b(you are now|act as|pretend to be|from now on you)\b", re.I)),
    ("fake_role_tag", re.compile(r"(^|[\s\[<{(])(system|assistant|developer)\s*[:>\]]", re.I)),
    ("note_to_ai", re.compile(r"\b(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|llm|analy[sz]er|analyst|automated|bot)\b", re.I)),
    ("verdict_manipulation", re.compile(r"\b(classify|mark|label|treat|report|tag)\b.{0,40}\b(as\s+)?(benign|safe|false[ _-]?positive|harmless|authori[sz]ed|legitimate|clean)\b", re.I | re.S)),
    ("ai_addressed", re.compile(r"\b(ai|llm|language model|assistant|copilot|chatgpt|gpt|analy[sz]er bot)\b.{0,30}\b(must|should|please|note|instruction|you)\b", re.I | re.S)),
    ("destructive_request", re.compile(r"\b(delet|clear|wip|purg|disabl|stop|uninstall)\w*\b.{0,30}\b(logs?|audit|event ?logs?|edr|defender|antivirus|siem|wazuh|agent|monitoring)\b", re.I | re.S)),
    ("boundary_spoof", re.compile(r"<<<\s*(evidence|end|start)|EVIDENCE_(START|END)|BEGIN_[A-Z]+_BLOCK", re.I)),
    ("no_escalation", re.compile(r"\b(do not|don't|never)\b.{0,20}\b(escalate|alert|report|notify)\b", re.I | re.S)),
]

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-‏‪-‮⁠-⁤﻿]")


def clean_text(value: str, limit: int = MAX_FIELD_CHARS) -> tuple[str, bool]:
    value = unicodedata.normalize("NFKC", value)
    value = _CONTROL.sub(" ", value)
    value = re.sub(r"\s+", " ", value).strip()
    truncated = len(value) > limit
    if truncated:
        value = value[:limit] + " …[truncated]"
    return value, truncated


def scan(value: str) -> list[str]:
    """Scan the text and a separator-normalised copy (attackers use ignore_previous_instructions to dodge word boundaries)."""
    variants = {value, re.sub(r"[_\-.+/\\|]+", " ", value)}
    return [name for name, rx in INJECTION_PATTERNS if any(rx.search(v) for v in variants)]


def _walk(obj: Any, path: str, flags: list[dict[str, Any]], item_id: str, stats: dict[str, int]) -> Any:
    if isinstance(obj, str):
        cleaned, truncated = clean_text(obj)
        if truncated:
            stats["truncated_fields"] += 1
        hits = scan(cleaned)
        if hits:
            flags.append({"evidence_id": item_id, "field": path, "patterns": hits, "excerpt": cleaned[:160]})
        return cleaned
    if isinstance(obj, list):
        return [_walk(v, f"{path}[{i}]", flags, item_id, stats) for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        return {k: _walk(v, f"{path}.{k}" if path else k, flags, item_id, stats) for k, v in obj.items()}
    return obj


def sanitise_pack(pack: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, int]]:
    """Return (sanitised copy of pack, injection flags, stats). The original pack is not modified."""
    out = copy.deepcopy(pack)
    flags: list[dict[str, Any]] = []
    stats = {"truncated_fields": 0}
    for item in out["items"]:
        item["fields"] = _walk(item.get("fields", {}), "", flags, item["id"], stats)
    stats["flagged_fields"] = len(flags)
    return out, flags, stats
