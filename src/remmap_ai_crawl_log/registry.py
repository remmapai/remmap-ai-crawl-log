"""Versioned AI crawler registry and offline CIDR IP-range verification."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

from .models import BotProfile

REGISTRY_VERSION = "2026.12"

# Ordered so more specific tokens are evaluated before shorter substrings.
BOT_REGISTRY: tuple[BotProfile, ...] = (
    BotProfile(
        name="GPTBot",
        vendor="OpenAI",
        category="training",
        patterns=("gptbot",),
        description="OpenAI web crawler used to collect training data for foundation models.",
        docs_url="https://platform.openai.com/docs/bots",
    ),
    BotProfile(
        name="ChatGPT-User",
        vendor="OpenAI",
        category="user-fetch",
        patterns=("chatgpt-user",),
        description="OpenAI on-demand fetcher triggered by ChatGPT user actions.",
        docs_url="https://platform.openai.com/docs/bots",
    ),
    BotProfile(
        name="OAI-SearchBot",
        vendor="OpenAI",
        category="search",
        patterns=("oai-searchbot",),
        description="OpenAI search indexing crawler for ChatGPT Search.",
        docs_url="https://platform.openai.com/docs/bots",
    ),
    BotProfile(
        name="ClaudeBot",
        vendor="Anthropic",
        category="training",
        patterns=("claudebot",),
        description="Anthropic web crawler for model training datasets.",
        docs_url="https://support.anthropic.com/",
    ),
    BotProfile(
        name="Claude-Web",
        vendor="Anthropic",
        category="user-fetch",
        patterns=("claude-web",),
        description="Anthropic web-focused retrieval agent.",
        docs_url="https://support.anthropic.com/",
    ),
    BotProfile(
        name="anthropic-ai",
        vendor="Anthropic",
        category="training",
        patterns=("anthropic-ai",),
        description="Legacy Anthropic training crawler user-agent.",
        docs_url="https://support.anthropic.com/",
    ),
    BotProfile(
        name="Perplexity-User",
        vendor="Perplexity",
        category="user-fetch",
        patterns=("perplexity-user",),
        description="Perplexity on-demand page fetcher triggered by user queries.",
        docs_url="https://docs.perplexity.ai/guides/bots",
    ),
    BotProfile(
        name="PerplexityBot",
        vendor="Perplexity",
        category="search",
        patterns=("perplexitybot",),
        description="Perplexity search index crawler.",
        docs_url="https://docs.perplexity.ai/guides/bots",
    ),
    BotProfile(
        name="Google-Extended",
        vendor="Google",
        category="training",
        patterns=("google-extended",),
        description="Google AI training and Vertex AI grounding token.",
        docs_url="https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers",
    ),
    BotProfile(
        name="GoogleOther",
        vendor="Google",
        category="scraper",
        patterns=("googleother",),
        description="Google generic crawler used for R&D and non-search collection.",
        docs_url="https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers",
    ),
    BotProfile(
        name="Applebot-Extended",
        vendor="Apple",
        category="training",
        patterns=("applebot-extended",),
        description="Apple Intelligence model training crawler token.",
        docs_url="https://support.apple.com/en-us/119829",
    ),
    BotProfile(
        name="Bytespider",
        vendor="ByteDance",
        category="training",
        patterns=("bytespider",),
        description="ByteDance crawler used for AI model training and search.",
    ),
    BotProfile(
        name="CCBot",
        vendor="Common Crawl",
        category="training",
        patterns=("ccbot",),
        description="Common Crawl archival bot widely used in open AI training corpora.",
        docs_url="https://commoncrawl.org/ccbot",
    ),
    BotProfile(
        name="Meta-ExternalFetcher",
        vendor="Meta",
        category="user-fetch",
        patterns=("meta-externalfetcher",),
        description="Meta AI on-demand fetcher for user-initiated requests.",
        docs_url="https://developers.facebook.com/docs/sharing/webmasters/web-crawlers",
    ),
    BotProfile(
        name="Meta-ExternalAgent",
        vendor="Meta",
        category="training",
        patterns=("meta-externalagent",),
        description="Meta AI crawler used for model training and product improvement.",
        docs_url="https://developers.facebook.com/docs/sharing/webmasters/web-crawlers",
    ),
    BotProfile(
        name="Amazonbot",
        vendor="Amazon",
        category="search",
        patterns=("amazonbot",),
        description="Amazon web crawler powering Alexa and AI answer services.",
        docs_url="https://developer.amazon.com/support/amazonbot",
    ),
    BotProfile(
        name="Cohere-ai",
        vendor="Cohere",
        category="training",
        patterns=("cohere-ai", "cohere-training-data-crawler"),
        description="Cohere AI web crawler for retrieval and training.",
    ),
    BotProfile(
        name="Diffbot",
        vendor="Diffbot",
        category="scraper",
        patterns=("diffbot",),
        description="Diffbot structured knowledge-graph extraction crawler.",
    ),
    BotProfile(
        name="YouBot",
        vendor="You.com",
        category="search",
        patterns=("youbot",),
        description="You.com AI search index crawler.",
    ),
    BotProfile(
        name="DuckAssistBot",
        vendor="DuckDuckGo",
        category="search",
        patterns=("duckassistbot",),
        description="DuckDuckGo DuckAssist AI answer crawler.",
    ),
)

BOT_BY_NAME: dict[str, BotProfile] = {b.name: b for b in BOT_REGISTRY}
BOT_BY_LOWER: dict[str, BotProfile] = {b.name.lower(): b for b in BOT_REGISTRY}


def match_bot(user_agent: str) -> BotProfile | None:
    """Match a User-Agent string against the AI crawler registry."""
    if not user_agent or user_agent == "-":
        return None
    ua_lower = user_agent.lower()
    for profile in BOT_REGISTRY:
        for pat in profile.patterns:
            if pat in ua_lower:
                return profile
    return None


class IPRangeVerifier:
    """Offline CIDR IP-range verifier for detecting spoofed AI crawler User-Agents."""

    def __init__(self, ranges_by_bot: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]) -> None:
        self._ranges = {k.lower(): v for k, v in ranges_by_bot.items() if v}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IPRangeVerifier":
        parsed: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        for bot_name, raw_val in data.items():
            if bot_name.startswith("_") or bot_name in ("version", "updated", "comment"):
                continue
            cidrs: list[str] = []
            if isinstance(raw_val, list):
                for item in raw_val:
                    if isinstance(item, str):
                        cidrs.append(item)
                    elif isinstance(item, dict):
                        for key in ("ipv4Prefix", "ipv6Prefix", "cidr", "prefix"):
                            if isinstance(item.get(key), str):
                                cidrs.append(item[key])
            elif isinstance(raw_val, dict):
                prefixes = raw_val.get("prefixes", [])
                if isinstance(prefixes, list):
                    for item in prefixes:
                        if isinstance(item, str):
                            cidrs.append(item)
                        elif isinstance(item, dict):
                            for key in ("ipv4Prefix", "ipv6Prefix", "cidr", "prefix"):
                                if isinstance(item.get(key), str):
                                    cidrs.append(item[key])
            nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
            for cidr in cidrs:
                try:
                    nets.append(ipaddress.ip_network(cidr.strip(), strict=False))
                except ValueError:
                    continue
            if nets:
                parsed[bot_name.lower()] = nets
        return cls(parsed)

    @classmethod
    def from_file(cls, path: str | Path) -> "IPRangeVerifier":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"IP ranges JSON must be an object mapping bot names to CIDRs: {path}")
        return cls.from_dict(raw)

    @property
    def configured_bots(self) -> list[str]:
        return sorted(self._ranges.keys())

    def has_bot(self, bot_name: str) -> bool:
        return bot_name.lower() in self._ranges

    def verify(self, bot_name: str, raw_ip: str) -> bool | None:
        """Return True if IP is in bot's CIDR ranges, False if spoofed, None if bot not configured."""
        nets = self._ranges.get(bot_name.lower())
        if not nets:
            return None
        if not raw_ip or raw_ip == "-":
            return False
        # Strip optional port or IPv6 brackets
        ip_str = raw_ip.strip()
        if ip_str.startswith("[") and "]" in ip_str:
            ip_str = ip_str[1 : ip_str.index("]")]
        elif ip_str.count(":") == 1 and "." in ip_str:
            ip_str = ip_str.split(":", 1)[0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in nets)
