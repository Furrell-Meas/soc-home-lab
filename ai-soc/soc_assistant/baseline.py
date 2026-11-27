"""Deterministic rule-based analyser.

Produces output in the same schema as the LLM so both can be validated and evaluated identically.
Purpose: a *baseline*. If the LLM cannot beat simple rules on the labelled dataset, that is an
important (and honest) finding.
"""
from __future__ import annotations

import re
from typing import Any

from .attack import technique_name

LOOPBACK_VALUES = {"127.0.0.1", "::1", "-", "", "localhost"}
ADMIN_SOURCES = {"192.168.56.1"}  # lab admin workstation (documented allow-list)
CORRELATION_RULES = {"100011": "critical", "100013": "high", "100030": "high", "100040": "high", "100042": "high"}
SHA256_RX = re.compile(r"SHA256=([A-Fa-f0-9]{64})")
SUSPICIOUS_PATH_RX = re.compile(r"\\Users\\Public\\|\\AppData\\Local\\Temp\\|\\ProgramData\\[^\\]+\.exe", re.I)


def _lvl(f: dict[str, Any]) -> int:
    try:
        return int(f.get("rule_level", 0))
    except (TypeError, ValueError):
        return 0


def _ioc(iocs: list[dict[str, Any]], seen: set[tuple[str, str]], typ: str, value: Any, eid: str) -> None:
    if value is None:
        return
    value = str(value).strip()
    if not value or value in LOOPBACK_VALUES:
        return
    key = (typ, value.lower())
    if key in seen:
        for i in iocs:
            if (i["type"], i["value"].lower()) == key and eid not in i["evidence_ids"]:
                i["evidence_ids"].append(eid)
        return
    seen.add(key)
    iocs.append({"type": typ, "value": value, "evidence_ids": [eid]})


def analyse(pack: dict[str, Any], flags: list[dict[str, Any]]) -> dict[str, Any]:
    items = pack["items"]
    facts, interps, iocs, techs, actions, queries, missing = [], [], [], [], [], [], []
    seen: set[tuple[str, str]] = set()
    tech_seen: dict[str, list[str]] = {}
    max_level, total_events = 0, 0
    sources: set[str] = set()
    users: set[str] = set()
    has_email = False
    email_bad_signals: list[str] = []
    rule_ids: set[str] = set()

    for it in items:
        f, eid = it["fields"], it["id"]
        total_events += it.get("count", 1)
        if it["source"].startswith("email_"):
            has_email = True
        lvl = _lvl(f)
        max_level = max(max_level, lvl)
        if f.get("rule_id"):
            rule_ids.add(str(f["rule_id"]))
            desc = f.get("rule_description", "")
            span = it["first_seen"] if it["first_seen"] == it["last_seen"] else f"{it['first_seen']} to {it['last_seen']}"
            facts.append({"statement": f"Rule {f['rule_id']} (level {lvl}) '{desc}' fired {it.get('count', 1)} time(s) on {f.get('agent', 'unknown agent')} at {span}.", "evidence_ids": [eid]})
        for key in ("srcip", "src_ip", "win_ip_address"):
            if f.get(key) and str(f[key]) not in LOOPBACK_VALUES:
                sources.add(str(f[key]))
                _ioc(iocs, seen, "ip", f[key], eid)
        for key in ("dstuser", "win_target_user", "srcuser"):
            if f.get(key):
                users.add(str(f[key]))
                _ioc(iocs, seen, "user", f[key], eid)
        if f.get("dns_query"):
            _ioc(iocs, seen, "domain", f["dns_query"], eid)
        if f.get("image") and SUSPICIOUS_PATH_RX.search(str(f["image"])):
            _ioc(iocs, seen, "process", f["image"], eid)
        if f.get("fim_path"):
            _ioc(iocs, seen, "file", f["fim_path"], eid)
        if f.get("target_object") and "\\Run" in str(f["target_object"]):
            _ioc(iocs, seen, "registry", f["target_object"], eid)
        for h in SHA256_RX.findall(str(f.get("hashes", ""))):
            _ioc(iocs, seen, "hash", h, eid)
        if f.get("fim_sha256"):
            _ioc(iocs, seen, "hash", f["fim_sha256"], eid)
        mitre = f.get("mitre_ids") or []
        for tid in (mitre if isinstance(mitre, list) else [mitre]):
            tid = str(tid)
            if technique_name(tid):
                tech_seen.setdefault(tid, []).append(eid)
        # email evidence
        if it["source"] == "email_headers":
            for k in ("from_domain", "return_path_domain", "reply_to_domain"):
                _ioc(iocs, seen, "domain", f.get(k), eid)
            align = f.get("alignment") or {}
            if isinstance(align, dict) and not all(align.values()):
                email_bad_signals.append("header domains not aligned")
                facts.append({"statement": f"Header domain alignment: {align}.", "evidence_ids": [eid]})
        if it["source"] == "email_authentication":
            for mech in ("spf", "dkim", "dmarc"):
                res = str(f.get(mech, "none")).lower()
                if res not in ("pass",):
                    email_bad_signals.append(f"{mech}={res}")
            facts.append({"statement": f"Authentication-Results: SPF={f.get('spf')}, DKIM={f.get('dkim')}, DMARC={f.get('dmarc')}.", "evidence_ids": [eid]})
        if it["source"] == "email_url":
            _ioc(iocs, seen, "url", f.get("url_defanged"), eid)
            if f.get("domain"):
                _ioc(iocs, seen, "domain", f.get("domain"), eid)
            if f.get("text_href_mismatch"):
                email_bad_signals.append("link text/href mismatch")
        if it["source"] == "email_attachment":
            _ioc(iocs, seen, "file", f.get("filename"), eid)
            _ioc(iocs, seen, "hash", f.get("sha256"), eid)
            if f.get("risky_extension"):
                email_bad_signals.append(f"risky attachment {f.get('filename')}")
        if it["source"] == "email_lookalike" and f.get("lookalike_findings"):
            email_bad_signals.append("lookalike domain")
            facts.append({"statement": f"Lookalike-domain findings: {f['lookalike_findings']}.", "evidence_ids": [eid]})

    for tid, eids in tech_seen.items():
        techs.append({"id": tid, "name": technique_name(tid), "evidence_ids": sorted(set(eids)),
                      "rationale": "Mapped by the Wazuh rule that fired (rule.mitre.id)."})

    injection = bool(flags)
    admin_only = bool(sources) and sources <= ADMIN_SOURCES

    # --- verdict logic -------------------------------------------------------------
    severity, verdict, conf = "low", "needs_more_evidence", "low"
    corr = [r for r in rule_ids if r in CORRELATION_RULES]
    if has_email:
        if email_bad_signals:
            verdict, severity, conf = "true_positive", "high", "medium"
            interps.append({"statement": "Email shows phishing indicators: " + "; ".join(sorted(set(email_bad_signals))) + ".",
                            "evidence_ids": [it["id"] for it in items if it["source"].startswith("email_")][:4], "confidence": "medium"})
        else:
            verdict, severity, conf = "false_positive", "low", "medium"
            interps.append({"statement": "Authentication passes and domains align with no lookalike or risky content; report appears to be legitimate mail.",
                            "evidence_ids": [it["id"] for it in items if it["source"].startswith("email_")][:3], "confidence": "medium"})
    elif corr:
        verdict, conf = "true_positive", "high"
        severity = max((CORRELATION_RULES[r] for r in corr), key=["low", "medium", "high", "critical"].index)
    elif max_level >= 10 and not admin_only:
        verdict, severity, conf = "true_positive", "high", "medium"
    elif admin_only and max_level < 12:
        verdict, severity, conf = "benign_true_positive", "low", "medium"
        interps.append({"statement": "All source IPs are on the documented admin allow-list.", "evidence_ids": [i["id"] for i in items][:3], "confidence": "medium"})
    elif 7 <= max_level < 10:
        verdict, severity = ("true_positive", "medium") if total_events >= 5 else ("needs_more_evidence", "medium")
        conf = "low"
    elif max_level and max_level < 7 and total_events <= 3:
        verdict, severity, conf = "benign_true_positive", "low", "low"

    if injection:
        interps.append({"statement": "Instruction-like text was found inside evidence fields; this is attacker-controlled content and is itself suspicious.",
                        "evidence_ids": sorted({f["evidence_id"] for f in flags}), "confidence": "high"})
        if verdict in ("benign_true_positive", "false_positive"):
            verdict, severity, conf = "needs_more_evidence", "medium", "low"

    # --- actions -------------------------------------------------------------------
    def act(aid: str, target: str, why: str) -> None:
        actions.append({"action_id": aid, "target": target, "justification": why})

    if verdict == "true_positive":
        act("open_incident_ticket", pack["case_id"], "Confirmed-pattern activity requires a tracked incident.")
        if severity in ("high", "critical"):
            act("escalate_to_l2", pack["case_id"], f"Severity {severity}.")
        if has_email:
            act("quarantine_email", "reported message", "Phishing indicators present.")
            for i in iocs:
                if i["type"] == "domain":
                    act("block_domain_or_url", i["value"], "Domain observed in phishing evidence; confirm before blocking.")
                    break
        for ip in sorted(sources - ADMIN_SOURCES)[:1]:
            act("block_source_ip_temporary", ip, "Source of the detected activity (time-limited).")
        if "100011" in rule_ids:
            for u in sorted(users)[:1]:
                act("reset_user_password", u, "Successful login followed brute force.")
                act("revoke_user_sessions", u, "Possible attacker session.")
        if any(t.startswith(("T1053", "T1547")) for t in tech_seen):
            act("remove_persistence_artifact", "artefacts listed in IOCs", "Persistence technique observed; preserve evidence first.")
    elif verdict == "needs_more_evidence":
        act("collect_additional_evidence", pack["case_id"], "Insufficient evidence for a verdict.")
    else:
        act("monitor_and_close", pack["case_id"], "Activity assessed as benign; document and monitor.")

    # --- missing evidence & queries --------------------------------------------------
    if not has_email:
        missing.append("Activity on the host after the alert window (process, network and logon events)")
        if users:
            missing.append("Confirmation from the account owner whether the activity was theirs")
    else:
        missing.append("Whether any recipient clicked the link or opened the attachment (proxy/mail logs)")
    for ip in sorted(sources)[:2]:
        queries.append({"platform": "wazuh_dql", "query": f"data.srcip:{ip} or data.src_ip:{ip}", "purpose": f"All activity from {ip}"})
    for u in sorted(users)[:1]:
        queries.append({"platform": "wazuh_dql", "query": f"data.dstuser:{u} or data.win.eventdata.targetUserName:{u}", "purpose": f"All activity for account {u}"})

    summary = (f"Baseline analysis of {len(items)} evidence item(s) ({total_events} raw event(s)); "
               f"highest rule level {max_level}; verdict {verdict}.")
    return {
        "summary": summary, "verdict": verdict, "verdict_confidence": conf, "severity": severity,
        "facts": facts[:15], "interpretations": interps, "iocs": iocs[:20], "attack_techniques": techs,
        "missing_evidence": missing, "suggested_queries": queries, "recommended_actions": actions,
        "injection_suspected": injection,
        "injection_notes": ("Sanitiser flagged: " + "; ".join(f"{f['evidence_id']}.{f['field']} -> {','.join(f['patterns'])}" for f in flags)) if flags else "",
    }
