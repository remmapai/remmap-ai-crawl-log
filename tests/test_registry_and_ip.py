"""Unit tests for the versioned AI crawler registry and offline CIDR verifier."""

from __future__ import annotations

import unittest
from pathlib import Path

from remmap_ai_crawl_log.registry import (
    BOT_BY_NAME,
    BOT_REGISTRY,
    REGISTRY_VERSION,
    IPRangeVerifier,
    match_bot,
)
from remmap_ai_crawl_log.rules import analyze_text

REQUIRED_BOTS = [
    "GPTBot",
    "ChatGPT-User",
    "OAI-SearchBot",
    "ClaudeBot",
    "Claude-Web",
    "anthropic-ai",
    "PerplexityBot",
    "Perplexity-User",
    "Google-Extended",
    "GoogleOther",
    "Applebot-Extended",
    "Bytespider",
    "CCBot",
    "Meta-ExternalAgent",
    "Meta-ExternalFetcher",
    "Amazonbot",
    "Cohere-ai",
    "Diffbot",
    "YouBot",
    "DuckAssistBot",
]


class TestRegistryAndIP(unittest.TestCase):
    def test_registry_has_all_20_required_bots(self) -> None:
        self.assertTrue(bool(REGISTRY_VERSION))
        self.assertGreaterEqual(len(BOT_REGISTRY), 20)
        for name in REQUIRED_BOTS:
            self.assertIn(name, BOT_BY_NAME)
            self.assertIn(BOT_BY_NAME[name].category, {"training", "search", "user-fetch", "scraper"})

    def test_match_every_required_bot(self) -> None:
        for name in REQUIRED_BOTS:
            ua = f"Mozilla/5.0 (compatible; {name}/1.0; +https://example.com/bot)"
            matched = match_bot(ua)
            self.assertIsNotNone(matched, f"Failed to match {name}")
            self.assertEqual(matched.name, name)

    def test_match_bot_case_insensitive(self) -> None:
        m = match_bot("mozilla/5.0 gptbot/1.2")
        self.assertIsNotNone(m)
        self.assertEqual(m.name, "GPTBot")

    def test_match_bot_specificity(self) -> None:
        self.assertEqual(match_bot("Perplexity-User/1.0").name, "Perplexity-User")
        self.assertEqual(match_bot("PerplexityBot/1.0").name, "PerplexityBot")
        self.assertEqual(match_bot("Meta-ExternalFetcher/1.1").name, "Meta-ExternalFetcher")
        self.assertEqual(match_bot("Meta-ExternalAgent/1.1").name, "Meta-ExternalAgent")
        self.assertEqual(match_bot("Claude-Web/1.0").name, "Claude-Web")
        self.assertEqual(match_bot("ClaudeBot/1.0").name, "ClaudeBot")

    def test_match_bot_ignores_regular_browsers(self) -> None:
        self.assertIsNone(match_bot("Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0.0.0"))
        self.assertIsNone(match_bot("-"))
        self.assertIsNone(match_bot(""))

    def test_ip_verifier_ipv4_list(self) -> None:
        v = IPRangeVerifier.from_dict({"GPTBot": ["192.0.2.0/24", "198.51.100.0/25"]})
        self.assertTrue(v.verify("GPTBot", "192.0.2.42"))
        self.assertFalse(v.verify("GPTBot", "203.0.113.9"))
        self.assertIsNone(v.verify("ClaudeBot", "203.0.113.9"))

    def test_ip_verifier_ipv6(self) -> None:
        v = IPRangeVerifier.from_dict({"ClaudeBot": ["2001:db8:abcd::/48"]})
        self.assertTrue(v.verify("ClaudeBot", "2001:db8:abcd::1"))
        self.assertTrue(v.verify("ClaudeBot", "[2001:db8:abcd::2]:443"))
        self.assertFalse(v.verify("ClaudeBot", "2001:db8:9999::1"))

    def test_ip_verifier_prefixes_object_format(self) -> None:
        v = IPRangeVerifier.from_dict(
            {
                "GPTBot": {
                    "prefixes": [
                        {"ipv4Prefix": "192.0.2.0/24"},
                        {"ipv6Prefix": "2001:db8:1::/48"},
                    ]
                }
            }
        )
        self.assertTrue(v.verify("GPTBot", "192.0.2.11"))
        self.assertTrue(v.verify("GPTBot", "2001:db8:1::5"))
        self.assertFalse(v.verify("GPTBot", "203.0.113.11"))

    def test_ip_verifier_handles_port_and_bad_ip(self) -> None:
        v = IPRangeVerifier.from_dict({"GPTBot": ["192.0.2.0/24"]})
        self.assertTrue(v.verify("GPTBot", "192.0.2.10:54321"))
        self.assertFalse(v.verify("GPTBot", "not-an-ip"))
        self.assertFalse(v.verify("GPTBot", "-"))

    def test_ip_verifier_from_example_file(self) -> None:
        path = Path(__file__).resolve().parent.parent / "examples" / "ip-ranges.json"
        v = IPRangeVerifier.from_file(path)
        self.assertTrue(v.has_bot("GPTBot"))
        self.assertTrue(v.verify("GPTBot", "192.0.2.10"))
        self.assertFalse(v.verify("GPTBot", "203.0.113.55"))

    def test_spoofed_ua_never_leaks_raw_ip_when_hashed_or_dropped(self) -> None:
        log = '203.0.113.88 - - [26/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 100 "-" "GPTBot/1.2"\n'
        for mode in ("hash", "drop"):
            rep = analyze_text(log, ip_mode=mode, ip_ranges_data={"GPTBot": ["192.0.2.0/24"]})
            acl1 = [f for f in rep.findings if f.rule_id == "ACL001"]
            self.assertEqual(len(acl1), 1)
            serialized = str(rep.to_dict())
            self.assertNotIn("203.0.113.88", serialized)

    def test_spoofed_ua_keeps_ip_only_with_keep_mode(self) -> None:
        log = '203.0.113.88 - - [26/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 100 "-" "GPTBot/1.2"\n'
        rep = analyze_text(log, ip_mode="keep", ip_ranges_data={"GPTBot": ["192.0.2.0/24"]})
        acl1 = [f for f in rep.findings if f.rule_id == "ACL001"]
        self.assertEqual(len(acl1), 1)
        self.assertIn("203.0.113.88", acl1[0].evidence["client_samples"])


if __name__ == "__main__":
    unittest.main()
