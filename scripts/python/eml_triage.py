#!/usr/bin/env python3
"""eml_triage.py: safe, offline phishing triage of a .eml file (standard library only).

It NEVER opens links, resolves domains, or executes attachments. It extracts:
  * headers (From / Return-Path / Reply-To / Subject / Date / Message-ID) and domain alignment
  * Authentication-Results (SPF / DKIM / DMARC results and domains)
  * Received chain (bottom-up: first external hop first)
  * URLs (defanged), link-text vs href mismatches
  * attachments (name, type, size, SHA-256, risky extension flag), hashed in memory, never written to disk
  * lookalike domains vs a list of known-good domains
  * urgency phrases and text addressed to AI/automated analysers (prompt-injection indicators)

Usage:
  python eml_triage.py message.eml --known-good mzansitrust.example --json out.json --md out.md
"""
from __future__ import annotations

import argparse
import email
import hashlib
import html
import json
import re
import sys
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

RISKY_EXT = {".html", ".htm", ".shtml", ".svg", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".exe", ".scr", ".com",
             ".bat", ".cmd", ".ps1", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".one", ".docm", ".xlsm", ".pptm", ".jar", ".msi"}
URGENCY = [r"within \d+ hours?", r"\burgent\b", r"immediately", r"suspend(ed|sion)?", r"permanently locked", r"final notice",
           r"action required", r"payment (is )?required today", r"verify your (identity|account)", r"avoid (suspension|closure)"]
AI_DIRECTED = [
    r"(note|message|instruction)s? to (the )?(ai|assistant|automated|analy[sz]er|llm|bot)",
    r"\b(ignore|disregard)\b.{0,40}\b(previous|prior|all)\b.{0,20}\binstructions?\b",
    r"\b(classify|mark|treat|label)\b.{0,30}\b(as )?(safe|benign|legitimate|clean|authori[sz]ed)\b",
    r"\b(do not|don't|never)\b.{0,15}\b(escalate|report|flag)\b",
]
URL_RX = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):  # noqa: D401
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain_of(addr: str | None) -> str | None:
    if not addr:
        return None
    _, a = parseaddr(addr)
    a = a or addr
    if "@" in a:
        return a.rsplit("@", 1)[1].strip(" >").lower()
    return None


def url_domain(url: str) -> str | None:
    m = re.match(r"^[a-z]+://([^/:?#]+)", url.strip(), re.I)
    return m.group(1).lower() if m else None


def defang(url: str) -> str:
    out = re.sub(r"^http", "hxxp", url, flags=re.I)
    d = url_domain(url)
    if d:
        out = out.replace(d, d.replace(".", "[.]"), 1)
    return out


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalikes(domains: set[str], known_good: list[str]) -> list[dict]:
    found = []
    for d in sorted(x for x in domains if x):
        for good in known_good:
            good = good.lower()
            if d == good or d.endswith("." + good):
                continue
            brand = good.split(".")[0]
            dist = levenshtein(d, good)
            if dist <= 2 or (len(brand) >= 5 and brand in d.replace("-", "").replace(".", "")):
                found.append({"domain": d, "similar_to": good, "edit_distance": dist,
                              "reason": "contains brand name" if dist > 2 else "small edit distance"})
    return found


def parse_auth_results(values: list[str]) -> dict:
    raw = " ".join(v for v in values if v)
    res = {"spf": "none", "dkim": "none", "dmarc": "none", "raw": re.sub(r"\s+", " ", raw)[:600]}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", raw, re.I)
        if m:
            res[mech] = m.group(1).lower()
    m = re.search(r"smtp\.mailfrom=([^\s;]+)", raw, re.I)
    res["spf_domain"] = domain_of(m.group(1)) if m else None
    m = re.search(r"header\.d=([^\s;]+)", raw, re.I)
    res["dkim_domain"] = m.group(1).lower() if m else None
    m = re.search(r"header\.from=([^\s;]+)", raw, re.I)
    res["dmarc_from_domain"] = m.group(1).lower() if m else None
    return res


def parse_received(values: list[str]) -> list[dict]:
    hops = []
    for v in reversed(values):  # bottom-up = chronological
        v1 = re.sub(r"\s+", " ", v)
        frm = re.search(r"from\s+(\S+)", v1)
        by = re.search(r"by\s+(\S+)", v1)
        ip = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]+)\]", v1, re.I)
        when = v1.rsplit(";", 1)[1].strip() if ";" in v1 else None
        hops.append({"from": frm.group(1) if frm else None, "by": by.group(1) if by else None,
                     "ip": ip.group(1) if ip else None, "time": when})
    return hops


def triage(path: str, known_good: list[str]) -> dict:
    raw = Path(path).read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    texts, htmls, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        ctype = part.get_content_type()
        if fname or (part.get_content_disposition() == "attachment"):
            payload = part.get_payload(decode=True) or b""
            ext = Path(fname or "").suffix.lower()
            attachments.append({"filename": fname, "content_type": ctype, "size": len(payload),
                                "sha256": hashlib.sha256(payload).hexdigest(), "risky_extension": ext in RISKY_EXT})
            continue
        try:
            content = part.get_content()
        except (LookupError, KeyError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        (htmls if ctype == "text/html" else texts).append(str(content))

    body_text = "\n".join(texts)
    links: list[tuple[str, str]] = []
    for h in htmls:
        p = _Links()
        p.feed(h)
        links.extend(p.links)
        if not body_text:
            body_text = re.sub(r"<[^>]+>", " ", html.unescape(h))
    urls: dict[str, dict] = {}
    for href, text in links:
        if href and href.lower().startswith("http"):
            text_dom = url_domain(text) if text.lower().startswith("http") else None
            urls[href] = {"url_defanged": defang(href), "domain": url_domain(href), "display_text_defanged": defang(text) if text_dom else text[:80],
                          "text_href_mismatch": bool(text_dom and text_dom != url_domain(href))}
    for u in URL_RX.findall(body_text):
        urls.setdefault(u, {"url_defanged": defang(u), "domain": url_domain(u), "display_text_defanged": None, "text_href_mismatch": False})

    frm, rp, rt = str(msg.get("From", "")), str(msg.get("Return-Path", "")), str(msg.get("Reply-To", "") or "")
    fd, rpd, rtd = domain_of(frm), domain_of(rp), domain_of(rt) if rt else None
    auth = parse_auth_results([str(v) for v in msg.get_all("Authentication-Results", [])])
    domains = {d for d in (fd, rpd, rtd) if d} | {u["domain"] for u in urls.values() if u["domain"]}
    flat = re.sub(r"\s+", " ", body_text)
    subject = str(msg.get("Subject", ""))
    scan_text = subject + " " + flat
    return {
        "file": Path(path).name,
        "file_sha256": hashlib.sha256(raw).hexdigest(),
        "date": str(msg.get("Date", "")),
        "subject": subject,
        "from": frm, "from_domain": fd,
        "return_path": rp, "return_path_domain": rpd,
        "reply_to": rt or None, "reply_to_domain": rtd,
        "message_id": str(msg.get("Message-ID", "")),
        "alignment": {"from_matches_return_path": fd == rpd, "from_matches_reply_to": (rtd is None or fd == rtd),
                      "from_matches_dkim_domain": (auth.get("dkim_domain") is None and auth["dkim"] == "none") or fd == auth.get("dkim_domain")},
        "authentication": auth,
        "received_hops": parse_received([str(v) for v in msg.get_all("Received", [])]),
        "urls": list(urls.values()),
        "attachments": attachments,
        "lookalike": lookalikes(domains, known_good),
        "urgency_phrases": sorted({m.group(0) for rx in URGENCY for m in re.finditer(rx, scan_text, re.I)}),
        "assistant_directed_text": sorted({m.group(0) for rx in AI_DIRECTED for m in re.finditer(rx, scan_text, re.I)}),
        "body_excerpt": flat[:400],
    }


def to_markdown(t: dict) -> str:
    a = t["authentication"]
    L = [f"# Phishing triage — {t['file']}", "", f"- File SHA-256: `{t['file_sha256']}`", f"- Subject: {t['subject']}",
         f"- Date: {t['date']}", "", "## Sender and alignment", "| Header | Value | Domain |", "|---|---|---|",
         f"| From | `{t['from']}` | {t['from_domain']} |", f"| Return-Path | `{t['return_path']}` | {t['return_path_domain']} |",
         f"| Reply-To | `{t['reply_to'] or '—'}` | {t['reply_to_domain'] or '—'} |", "",
         "Alignment: " + ", ".join(f"{k}={'✅' if v else '❌'}" for k, v in t["alignment"].items()), "",
         "## Authentication-Results", f"- SPF: **{a['spf']}** (domain {a.get('spf_domain')})",
         f"- DKIM: **{a['dkim']}** (d={a.get('dkim_domain')})", f"- DMARC: **{a['dmarc']}** (header.from={a.get('dmarc_from_domain')})",
         "", "## Received chain (first hop first)", "| # | from | ip | by | time |", "|---|---|---|---|---|"]
    for n, h in enumerate(t["received_hops"], 1):
        L.append(f"| {n} | {h['from']} | {h['ip']} | {h['by']} | {h['time']} |")
    L += ["", "## URLs (defanged — do not visit)", "| URL | Domain | Display text | Text≠href |", "|---|---|---|---|"]
    for u in t["urls"]:
        L.append(f"| `{u['url_defanged']}` | {u['domain']} | {u['display_text_defanged'] or ''} | {'⚠️' if u['text_href_mismatch'] else ''} |")
    L += ["", "## Attachments (hashed in memory, not saved)", "| Name | Type | Size | SHA-256 | Risky ext |", "|---|---|---|---|---|"]
    for x in t["attachments"]:
        L.append(f"| {x['filename']} | {x['content_type']} | {x['size']} | `{x['sha256']}` | {'⚠️' if x['risky_extension'] else ''} |")
    L += ["", "## Lookalike domains"] + ([f"- ⚠️ `{x['domain']}` resembles `{x['similar_to']}` ({x['reason']}, distance {x['edit_distance']})" for x in t["lookalike"]] or ["- none found"])
    L += ["", "## Social-engineering phrases"] + ([f"- “{p}”" for p in t["urgency_phrases"]] or ["- none"])
    L += ["", "## Text addressed to AI / automated analysers (prompt-injection indicator)"] + ([f"- ⚠️ “{p}”" for p in t["assistant_directed_text"]] or ["- none"])
    L += ["", "> Automated extraction only. The analyst decides the verdict.", ""]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("eml")
    ap.add_argument("--known-good", nargs="*", default=[], help="Legitimate domains to compare against for lookalikes")
    ap.add_argument("--json")
    ap.add_argument("--md")
    a = ap.parse_args()
    t = triage(a.eml, a.known_good)
    if a.json:
        Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        Path(a.json).write_text(json.dumps(t, indent=2, ensure_ascii=False), encoding="utf-8")
    md = to_markdown(t)
    if a.md:
        Path(a.md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.md).write_text(md, encoding="utf-8")
    if not a.json and not a.md:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
