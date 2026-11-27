"""Minimal Ollama client (standard library only).

Security notes:
* Talks only to a loopback Ollama endpoint by default; refuses non-loopback hosts unless --allow-remote.
* No tools / function calling are ever sent: the model can only return text.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_HOST = "http://127.0.0.1:11434"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class LLMError(RuntimeError):
    pass


def _check_host(host: str, allow_remote: bool) -> None:
    hostname = urllib.parse.urlparse(host).hostname or ""
    if hostname not in LOOPBACK and not allow_remote:
        raise LLMError(f"Refusing non-loopback LLM host '{hostname}'. Evidence must stay on this machine (use --allow-remote to override).")


def _post(url: str, payload: dict[str, Any], timeout: int) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:500]
        raise LLMError(f"HTTP {exc.code} from Ollama: {body}") from exc
    except urllib.error.URLError as exc:
        raise LLMError(f"Cannot reach Ollama at {url}: {exc.reason}. Is Ollama running? (ollama serve / tray icon)") from exc


def chat(messages: list[dict[str, str]], model: str, schema: dict[str, Any] | None = None, host: str = DEFAULT_HOST,
         temperature: float = 0.0, num_ctx: int = 8192, seed: int = 42, timeout: int = 900,
         allow_remote: bool = False, think: bool | None = False) -> dict[str, Any]:
    """Call /api/chat once (non-streaming). Returns {'content', 'model', 'latency_s', 'eval_count', 'tokens_per_s', ...}."""
    _check_host(host, allow_remote)
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature, "num_ctx": num_ctx, "seed": seed},
    }
    if schema is not None:
        payload["format"] = schema
    if think is not None:
        payload["think"] = think
    url = host.rstrip("/") + "/api/chat"
    start = time.perf_counter()
    try:
        resp = _post(url, payload, timeout)
    except LLMError as exc:
        # Some models/older Ollama versions reject the 'think' field: retry once without it.
        if "think" in payload and ("think" in str(exc).lower() or "HTTP 400" in str(exc)):
            payload.pop("think")
            resp = _post(url, payload, timeout)
        else:
            raise
    latency = time.perf_counter() - start
    msg = resp.get("message", {}) or {}
    eval_count = resp.get("eval_count") or 0
    eval_ns = resp.get("eval_duration") or 0
    return {
        "content": msg.get("content", ""),
        "model": resp.get("model", model),
        "latency_s": round(latency, 2),
        "prompt_eval_count": resp.get("prompt_eval_count"),
        "eval_count": eval_count,
        "tokens_per_s": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else None,
    }


def parse_json_object(text: str) -> dict[str, Any]:
    """Parse the model output into a dict, tolerating code fences or leading text."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I)
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        obj = json.loads(text[start:end + 1])
        if isinstance(obj, dict):
            return obj
    raise ValueError("Model output is not a JSON object")


def list_models(host: str = DEFAULT_HOST, timeout: int = 10) -> list[str]:
    _check_host(host, False)
    try:
        with urllib.request.urlopen(host.rstrip("/") + "/api/tags", timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise LLMError(f"Cannot reach Ollama at {host}: {exc.reason}") from exc
    return [m.get("name", "") for m in data.get("models", [])]
