"""Local MITRE ATT&CK technique allow-list and allowed response actions."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
TECH_RX = re.compile(r"^T\d{4}(\.\d{3})?$")


@lru_cache(maxsize=1)
def techniques() -> dict[str, str]:
    data = json.loads((CONFIG_DIR / "attack_techniques.json").read_text(encoding="utf-8"))
    return data["techniques"]


def technique_name(tid: str) -> str | None:
    return techniques().get(tid)


@lru_cache(maxsize=1)
def actions_config() -> dict[str, Any]:
    return json.loads((CONFIG_DIR / "allowed_actions.json").read_text(encoding="utf-8"))


def allowed_action_ids() -> list[str]:
    return [a["id"] for a in actions_config()["allowed"]]


def forbidden_patterns() -> list[str]:
    return list(actions_config()["forbidden_patterns"])
