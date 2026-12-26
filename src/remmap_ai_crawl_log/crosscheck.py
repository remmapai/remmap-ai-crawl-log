"""Offline cross-check parsers for robots.txt, sitemap.xml, and llms.txt."""

from __future__ import annotations

import gzip
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit


def _normalize_path(raw: str) -> str:
    s = raw.strip()
    if not s:
        return "/"
    parsed = urlsplit(s)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return path


def _robots_pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile an RFC 9309 robots.txt path pattern (* and trailing $)."""
    anchored_end = pattern.endswith("$")
    body = pattern[:-1] if anchored_end else pattern
    escaped = re.escape(body).replace(r"\*", ".*")
    if anchored_end:
        escaped += "$"
    return re.compile("^" + escaped)


class RobotsPolicy:
    """RFC 9309 robots.txt parser and evaluator."""

    def __init__(self, groups: dict[str, list[tuple[str, str, re.Pattern[str]]]]) -> None:
        self._groups = groups

    @classmethod
    def from_text(cls, text: str) -> "RobotsPolicy":
        groups: dict[str, list[tuple[str, str, re.Pattern[str]]]] = {}
        current_agents: list[str] = []
        seen_rule_in_group = False

        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, val = line.split(":", 1)
            key = key.strip().lower()
            val = val.strip()
            if key == "user-agent":
                if seen_rule_in_group:
                    current_agents = []
                    seen_rule_in_group = False
                agent = val.lower()
                if agent:
                    current_agents.append(agent)
                    groups.setdefault(agent, [])
            elif key in ("disallow", "allow"):
                seen_rule_in_group = True
                if not current_agents:
                    continue
                if not val:
                    # Empty Disallow: means allow all (no-op rule)
                    continue
                pat = _robots_pattern_to_regex(val)
                for agent in current_agents:
                    groups.setdefault(agent, []).append((key, val, pat))
        return cls(groups)

    @classmethod
    def from_file(cls, path: str | Path) -> "RobotsPolicy":
        return cls.from_text(Path(path).read_text(encoding="utf-8", errors="replace"))

    def has_explicit_agent(self, bot_name: str) -> bool:
        return bot_name.lower() in self._groups

    def _rules_for_agent(self, bot_name: str) -> list[tuple[str, str, re.Pattern[str]]]:
        low = bot_name.lower()
        if low in self._groups:
            return self._groups[low]
        return self._groups.get("*", [])

    def is_allowed(self, bot_name: str, path: str) -> bool:
        """Evaluate RFC 9309 longest-match Allow/Disallow rule for bot_name and path."""
        rules = self._rules_for_agent(bot_name)
        if not rules:
            return True
        if not path.startswith("/"):
            path = "/" + path
        best_len = -1
        best_kind = "allow"
        for kind, raw_pat, regex in rules:
            if regex.match(path):
                plen = len(raw_pat)
                if plen > best_len or (plen == best_len and kind == "allow"):
                    best_len = plen
                    best_kind = kind
        return best_kind != "disallow"


class SitemapIndex:
    """Offline sitemap.xml (.xml or .xml.gz) path index."""

    def __init__(self, paths: set[str], raw_count: int) -> None:
        self.paths = paths
        self.raw_count = raw_count

    @classmethod
    def from_text(cls, text: str) -> "SitemapIndex":
        paths: set[str] = set()
        raw_count = 0
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ValueError(f"Invalid sitemap XML: {exc}") from exc
        for elem in root.iter():
            tag = elem.tag.rsplit("}", 1)[-1].lower()
            if tag == "loc" and elem.text:
                raw_count += 1
                paths.add(_normalize_path(elem.text))
        return cls(paths, raw_count)

    @classmethod
    def from_file(cls, path: str | Path) -> "SitemapIndex":
        p = Path(path)
        if p.suffix.lower() == ".gz":
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                return cls.from_text(fh.read())
        return cls.from_text(p.read_text(encoding="utf-8", errors="replace"))

    def contains(self, path: str) -> bool:
        return _normalize_path(path) in self.paths


_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_BARE_URL_RE = re.compile(r"""https?://[^\s)>"']+""")


class LlmsTxtPolicy:
    """Offline llms.txt parser extracting curated paths for AI crawler cross-checks."""

    def __init__(self, linked_paths: set[str]) -> None:
        self.linked_paths = linked_paths

    @classmethod
    def from_text(cls, text: str) -> "LlmsTxtPolicy":
        paths: set[str] = set()
        for m in _MD_LINK_RE.finditer(text):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "/")):
                paths.add(_normalize_path(target))
        for m in _BARE_URL_RE.finditer(text):
            paths.add(_normalize_path(m.group(0)))
        paths.discard("/llms.txt")
        return cls(paths)

    @classmethod
    def from_file(cls, path: str | Path) -> "LlmsTxtPolicy":
        return cls.from_text(Path(path).read_text(encoding="utf-8", errors="replace"))

    def matches_linked_path(self, path: str) -> bool:
        return _normalize_path(path) in self.linked_paths
