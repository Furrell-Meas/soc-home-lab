#!/usr/bin/env python3
"""check_links.py: verify that every relative Markdown link in the repository points to an existing file or folder.

  python scripts/python/check_links.py            # from the repo root
External (http/https/mailto) links and in-page anchors (#...) are not checked.
Exit code 1 if any link is broken.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMG = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")
FENCE = re.compile(r"```.*?```", re.S)


def main() -> int:
    broken, checked = [], 0
    for md in sorted(ROOT.rglob("*.md")):
        if any(part in {".git", "node_modules"} for part in md.parts):
            continue
        text = FENCE.sub("", md.read_text(encoding="utf-8"))
        for rx in (LINK, IMG):
            for target in rx.findall(text):
                if re.match(r"^(https?:|mailto:|#)", target):
                    continue
                path = target.split("#", 1)[0]
                if not path:
                    continue
                checked += 1
                if not (md.parent / path).resolve().exists():
                    broken.append(f"{md.relative_to(ROOT)} -> {target}")
    for b in broken:
        print("BROKEN:", b)
    print(f"{checked} relative links checked, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
