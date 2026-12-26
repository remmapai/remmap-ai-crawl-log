"""Bundled snapshot of officially published crawler IP ranges and a refresh helper."""

from __future__ import annotations

import json
import urllib.request
from importlib import resources
from typing import Any

OFFICIAL_SOURCES: dict[str, str] = {
    "GPTBot": "https://openai.com/gptbot.json",
    "ChatGPT-User": "https://openai.com/chatgpt-user.json",
    "OAI-SearchBot": "https://openai.com/searchbot.json",
    "ClaudeBot": "https://claude.com/crawling/bots.json",
    "PerplexityBot": "https://www.perplexity.ai/perplexitybot.json",
    "Perplexity-User": "https://www.perplexity.ai/perplexity-user.json",
    "GoogleOther": "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
    "Applebot-Extended": "https://search.developer.apple.com/applebot.json",
}

# Bots that share an operator's published crawler ranges.
SHARED_RANGES: dict[str, str] = {
    "Claude-Web": "ClaudeBot",
    "anthropic-ai": "ClaudeBot",
    "Google-Extended": "GoogleOther",
}


def load_bundled_ranges() -> dict[str, Any]:
    text = resources.files("remmap_ai_crawl_log").joinpath("data/official-ip-ranges.json").read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Bundled IP range snapshot is invalid")
    return data


def _extract_prefixes(doc: Any) -> list[str]:
    out: list[str] = []
    if isinstance(doc, dict):
        for item in doc.get("prefixes", []):
            if isinstance(item, dict):
                for key in ("ipv4Prefix", "ipv6Prefix"):
                    if isinstance(item.get(key), str):
                        out.append(item[key])
            elif isinstance(item, str):
                out.append(item)
    return out


def fetch_official_ranges(timeout: float = 20.0, opener: Any = None) -> dict[str, Any]:
    """Download current official crawler IP ranges (requires network access)."""
    result: dict[str, Any] = {"sources": dict(OFFICIAL_SOURCES), "published": {}}
    errors: dict[str, str] = {}
    for bot, url in OFFICIAL_SOURCES.items():
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "remmap-ai-crawl-log range refresh"})
            open_fn = opener or urllib.request.urlopen
            with open_fn(req, timeout=timeout) as resp:
                doc = json.loads(resp.read().decode("utf-8"))
            prefixes = _extract_prefixes(doc)
            if not prefixes:
                raise ValueError("no prefixes in response")
            result[bot] = prefixes
            if isinstance(doc, dict) and doc.get("creationTime"):
                result["published"][bot] = doc["creationTime"]
        except Exception as exc:  # noqa: BLE001 - report per-source failures
            errors[bot] = f"{type(exc).__name__}: {exc}"
    for alias, base in SHARED_RANGES.items():
        if base in result:
            result[alias] = list(result[base])
    if errors:
        result["errors"] = errors
    return result
