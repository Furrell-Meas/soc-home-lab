"""Build deterministic evidence packs from exported Wazuh alerts (JSONL) and phishing triage JSON.

Design rules:
* Deterministic: same input -> same pack (sorted by timestamp, stable IDs E001..).
* Minimal: only fields an analyst needs are copied (data minimisation, smaller prompts).
* Collapsed: repeated identical alerts (e.g. 300 failed SSH logins) become one item with a count,
  first/last timestamps, so small local models are not flooded.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

# Fields copied from a Wazuh alert into an evidence item: (output_name, dotted path in alert)
FIELD_MAP: list[tuple[str, str]] = [
    ("agent", "agent.name"),
    ("rule_id", "rule.id"),
    ("rule_level", "rule.level"),
    ("rule_description", "rule.description"),
    ("rule_groups", "rule.groups"),
    ("mitre_ids", "rule.mitre.id"),
    ("srcip", "data.srcip"),
    ("srcuser", "data.srcuser"),
    ("dstuser", "data.dstuser"),
    ("src_ip", "data.src_ip"),
    ("dest_ip", "data.dest_ip"),
    ("dest_port", "data.dest_port"),
    ("ids_signature", "data.alert.signature"),
    ("ids_signature_id", "data.alert.signature_id"),
    ("dns_query", "data.dns.rrname"),
    ("http_url", "data.http.url"),
    ("http_user_agent", "data.http.http_user_agent"),
    ("win_event_id", "data.win.system.eventID"),
    ("win_channel", "data.win.system.channel"),
    ("win_target_user", "data.win.eventdata.targetUserName"),
    ("win_subject_user", "data.win.eventdata.subjectUserName"),
    ("win_logon_type", "data.win.eventdata.logonType"),
    ("win_status", "data.win.eventdata.status"),
    ("win_substatus", "data.win.eventdata.subStatus"),
    ("win_ip_address", "data.win.eventdata.ipAddress"),
    ("image", "data.win.eventdata.image"),
    ("parent_image", "data.win.eventdata.parentImage"),
    ("command_line", "data.win.eventdata.commandLine"),
    ("parent_command_line", "data.win.eventdata.parentCommandLine"),
    ("process_guid", "data.win.eventdata.processGuid"),
    ("parent_process_guid", "data.win.eventdata.parentProcessGuid"),
    ("target_filename", "data.win.eventdata.targetFilename"),
    ("target_object", "data.win.eventdata.targetObject"),
    ("registry_details", "data.win.eventdata.details"),
    ("destination_ip", "data.win.eventdata.destinationIp"),
    ("destination_port", "data.win.eventdata.destinationPort"),
    ("hashes", "data.win.eventdata.hashes"),
    ("task_name", "data.win.eventdata.taskName"),
    ("script_block", "data.win.eventdata.scriptBlockText"),
    ("fim_path", "syscheck.path"),
    ("fim_event", "syscheck.event"),
    ("fim_sha256", "syscheck.sha256_after"),
    ("full_log", "full_log"),
]

# Fields that define "the same activity" when collapsing duplicates.
COLLAPSE_KEYS = (
    "agent", "rule_id", "srcip", "src_ip", "dstuser", "srcuser", "win_event_id", "win_target_user",
    "image", "command_line", "ids_signature_id", "dest_port", "dns_query", "http_url", "fim_path",
)

MAX_ITEMS_DEFAULT = 40


def _get(obj: dict[str, Any], dotted: str) -> Any:
    cur: Any = obj
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Load JSON Lines; also accepts a JSON array file."""
    text = Path(path).read_text(encoding="utf-8-sig")
    stripped = text.lstrip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        return [d for d in data if isinstance(d, dict)]
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:  # keep going, but report
            raise ValueError(f"{path}: line {n} is not valid JSON: {exc}") from exc
        if isinstance(obj, dict):
            out.append(obj)
    return out


def alert_to_fields(alert: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for name, path in FIELD_MAP:
        val = _get(alert, path)
        if val in (None, "", [], {}):
            continue
        fields[name] = val
    return fields


def _collapse_key(fields: dict[str, Any]) -> str:
    return json.dumps({k: fields.get(k) for k in COLLAPSE_KEYS}, sort_keys=True, default=str)


def build_items_from_alerts(alerts: Iterable[dict[str, Any]], collapse: bool = True) -> list[dict[str, Any]]:
    rows = []
    for idx, alert in enumerate(alerts):
        ts = str(alert.get("timestamp") or alert.get("@timestamp") or "")
        rows.append((ts, idx, alert_to_fields(alert)))
    rows.sort(key=lambda r: (r[0], r[1]))  # deterministic chronological order

    items: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    for ts, _idx, fields in rows:
        key = _collapse_key(fields) if collapse else f"{ts}-{_idx}"
        if collapse and key in index:
            item = index[key]
            item["count"] += 1
            item["last_seen"] = ts
            continue
        item = {"source": "wazuh_alert", "first_seen": ts, "last_seen": ts, "count": 1, "fields": fields}
        items.append(item)
        index[key] = item
    return items


def build_items_from_phishing(triage: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert eml_triage.py JSON into evidence items (one per aspect)."""
    ts = str(triage.get("date") or "")
    items = []

    def add(kind: str, fields: dict[str, Any]) -> None:
        clean = {k: v for k, v in fields.items() if v not in (None, "", [], {})}
        if clean:
            items.append({"source": f"email_{kind}", "first_seen": ts, "last_seen": ts, "count": 1, "fields": clean})

    add("headers", {
        "from": triage.get("from"), "return_path": triage.get("return_path"), "reply_to": triage.get("reply_to"),
        "subject": triage.get("subject"), "message_id": triage.get("message_id"),
        "from_domain": triage.get("from_domain"), "return_path_domain": triage.get("return_path_domain"),
        "reply_to_domain": triage.get("reply_to_domain"), "alignment": triage.get("alignment"),
    })
    add("authentication", triage.get("authentication") or {})
    add("received_chain", {"hops": triage.get("received_hops")})
    for url in triage.get("urls", [])[:10]:
        add("url", url if isinstance(url, dict) else {"url_defanged": url})
    for att in triage.get("attachments", [])[:5]:
        add("attachment", att)
    add("lookalike", {"lookalike_findings": triage.get("lookalike")})
    add("body_indicators", {
        "urgency_phrases": triage.get("urgency_phrases"),
        "assistant_directed_text": triage.get("assistant_directed_text"),
        "body_excerpt": triage.get("body_excerpt"),
    })
    return items


def finalise_pack(case_id: str, items: list[dict[str, Any]], sources: list[str], max_items: int = MAX_ITEMS_DEFAULT) -> dict[str, Any]:
    truncated = len(items) > max_items
    if truncated:
        # keep highest-signal items: highest rule level first, then earliest; then restore time order
        def level(it: dict[str, Any]) -> int:
            try:
                return int(it["fields"].get("rule_level", 0))
            except (TypeError, ValueError):
                return 0
        keep = sorted(items, key=lambda it: (-level(it), it["first_seen"]))[:max_items]
        keep_ids = {id(x) for x in keep}
        items = [it for it in items if id(it) in keep_ids]
    for n, item in enumerate(items, 1):
        item["id"] = f"E{n:03d}"
    pack = {
        "case_id": case_id,
        "schema": "soc-lab-evidence-pack/1",
        "sources": sources,
        "item_count": len(items),
        "truncated": truncated,
        "items": [{"id": it["id"], **{k: v for k, v in it.items() if k != "id"}} for it in items],
    }
    canonical = json.dumps(pack["items"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    pack["items_sha256"] = hashlib.sha256(canonical).hexdigest()
    return pack


def build_pack(case_id: str, alerts: list[dict[str, Any]] | None = None, phishing: list[dict[str, Any]] | None = None,
               sources: list[str] | None = None, collapse: bool = True, max_items: int = MAX_ITEMS_DEFAULT) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    if alerts:
        items.extend(build_items_from_alerts(alerts, collapse=collapse))
    for tri in phishing or []:
        items.extend(build_items_from_phishing(tri))
    items.sort(key=lambda it: it["first_seen"])  # stable sort keeps alert order for equal timestamps
    return finalise_pack(case_id, items, sources or [], max_items=max_items)


def _flatten(obj: Any) -> list[str]:
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in [str(k)] + _flatten(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _flatten(v)]
    return [str(obj)]


def item_text(item: dict[str, Any]) -> str:
    """Flatten an evidence item to plain searchable text (no JSON escaping), used for verbatim IOC checks."""
    return " | ".join(_flatten(item.get("fields", {})))


def timeline(pack: dict[str, Any]) -> list[dict[str, Any]]:
    """Deterministic timeline rows: never produced by the LLM."""
    rows = []
    for it in pack["items"]:
        f = it["fields"]
        what = f.get("rule_description") or f.get("ids_signature") or it["source"]
        rows.append({
            "id": it["id"], "first_seen": it["first_seen"], "last_seen": it["last_seen"], "count": it["count"],
            "what": what, "rule_id": f.get("rule_id"), "level": f.get("rule_level"),
            "who": f.get("dstuser") or f.get("win_target_user") or f.get("srcuser") or f.get("win_subject_user"),
            "where": f.get("agent"), "from": f.get("srcip") or f.get("src_ip") or f.get("win_ip_address"),
        })
    return rows
