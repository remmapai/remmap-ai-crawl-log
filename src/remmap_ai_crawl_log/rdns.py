"""Optional forward-confirmed reverse DNS (FCrDNS) verification for declared crawlers.

Disabled by default so analysis stays fully offline. When enabled, each distinct
client IP that claims a known crawler User-Agent is checked once:
1. reverse lookup of the IP (PTR) must return a hostname,
2. the hostname must belong to the operator's official crawler domains,
3. a forward lookup of that hostname must include the original IP.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable

# Official reverse-DNS suffixes published by crawler operators.
BOT_RDNS_SUFFIXES: dict[str, tuple[str, ...]] = {
    "gptbot": (".openai.com",),
    "chatgpt-user": (".openai.com",),
    "oai-searchbot": (".openai.com",),
    "claudebot": (".anthropic.com",),
    "claude-web": (".anthropic.com",),
    "anthropic-ai": (".anthropic.com",),
    "perplexitybot": (".perplexity.ai", ".perplexity.com"),
    "perplexity-user": (".perplexity.ai", ".perplexity.com"),
    "googleother": (".googlebot.com", ".google.com"),
    "google-extended": (".googlebot.com", ".google.com"),
    "applebot-extended": (".applebot.apple.com",),
    "bingbot": (".search.msn.com",),
    "duckassistbot": (".duckduckgo.com",),
}

Resolver = Callable[[str], tuple[str, bool]]


def _normalize_ip(raw_ip: str) -> str:
    ip = (raw_ip or "").strip()
    if ip.startswith("[") and "]" in ip:
        ip = ip[1 : ip.index("]")]
    elif ip.count(":") == 1 and "." in ip:
        ip = ip.split(":", 1)[0]
    return ip


def host_matches_suffix(hostname: str, suffixes: tuple[str, ...]) -> bool:
    host = (hostname or "").rstrip(".").lower()
    for suffix in suffixes:
        bare = suffix.lstrip(".")
        if host == bare or host.endswith(suffix):
            return True
    return False


class ReverseDnsVerifier:
    """Caches FCrDNS results per IP."""

    def __init__(self, timeout: float = 3.0, resolver: Resolver | None = None) -> None:
        self.timeout = timeout
        self._resolver = resolver or self._resolve
        self._cache: dict[str, tuple[str, bool]] = {}

    def _resolve(self, ip: str) -> tuple[str, bool]:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout)
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
        except (socket.herror, socket.gaierror, socket.timeout, OSError):
            return "", False
        finally:
            socket.setdefaulttimeout(old_timeout)
        try:
            infos = socket.getaddrinfo(hostname, None)
        except (socket.gaierror, socket.timeout, OSError):
            return hostname, False
        try:
            target = ipaddress.ip_address(ip)
        except ValueError:
            return hostname, False
        for info in infos:
            addr = str(info[4][0]).split("%", 1)[0]
            try:
                if ipaddress.ip_address(addr) == target:
                    return hostname, True
            except ValueError:
                continue
        return hostname, False

    def check(self, bot_name: str, raw_ip: str) -> tuple[str, bool | None]:
        """Return (hostname, verified). verified is None when the bot has no known rDNS domains or IP invalid."""
        suffixes = BOT_RDNS_SUFFIXES.get(bot_name.lower())
        if not suffixes:
            return "", None
        ip = _normalize_ip(raw_ip)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return "", False
        if ip not in self._cache:
            self._cache[ip] = self._resolver(ip)
        hostname, confirmed = self._cache[ip]
        if not hostname or not confirmed:
            return hostname, False
        return hostname, host_matches_suffix(hostname, suffixes)
