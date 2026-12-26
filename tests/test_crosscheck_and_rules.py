"""Unit tests for robots.txt, sitemap.xml, llms.txt cross-checks and ACL001-ACL016 rules."""

from __future__ import annotations

import gzip
import tempfile
import unittest
from pathlib import Path

from remmap_ai_crawl_log.crosscheck import LlmsTxtPolicy, RobotsPolicy, SitemapIndex
from remmap_ai_crawl_log.rules import RULES, analyze_text


def _nginx_line(
    path: str = "/",
    *,
    ip: str = "192.0.2.10",
    ua: str = "GPTBot/1.2",
    status: int = 200,
    size: int = 1000,
    method: str = "GET",
    ts: str = "26/Dec/2026:10:00:01 +0000",
) -> str:
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"\n'


class TestCrossCheckAndRules(unittest.TestCase):
    def test_robots_rfc9309_longest_match_and_wildcards(self) -> None:
        robots = RobotsPolicy.from_text(
            """
            # Comment line
            User-agent: GPTBot
            Disallow: /private/
            Allow: /private/public-doc
            Disallow: /*.pdf$

            User-agent: *
            Disallow: /admin/
            """
        )
        self.assertTrue(robots.has_explicit_agent("GPTBot"))
        self.assertFalse(robots.has_explicit_agent("ClaudeBot"))
        self.assertFalse(robots.is_allowed("GPTBot", "/private/secret"))
        self.assertTrue(robots.is_allowed("GPTBot", "/private/public-doc"))
        self.assertFalse(robots.is_allowed("GPTBot", "/docs/whitepaper.pdf"))
        self.assertTrue(robots.is_allowed("GPTBot", "/docs/whitepaper.pdf.html"))
        self.assertFalse(robots.is_allowed("ClaudeBot", "/admin/panel"))
        self.assertTrue(robots.is_allowed("ClaudeBot", "/private/secret"))

    def test_robots_empty_disallow_allows_all(self) -> None:
        robots = RobotsPolicy.from_text("User-agent: GPTBot\nDisallow:\n")
        self.assertTrue(robots.is_allowed("GPTBot", "/anything"))

    def test_sitemap_xml_and_gzip(self) -> None:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://example.com/docs/</loc></url>"
            "<url><loc>https://example.com/blog/post-1</loc></url>"
            "</urlset>"
        )
        sm = SitemapIndex.from_text(xml)
        self.assertTrue(sm.contains("/docs"))
        self.assertTrue(sm.contains("/docs/"))
        self.assertFalse(sm.contains("/orphan"))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sitemap.xml.gz"
            with gzip.open(p, "wt", encoding="utf-8") as fh:
                fh.write(xml)
            sm2 = SitemapIndex.from_file(p)
            self.assertTrue(sm2.contains("/blog/post-1"))

    def test_llms_txt_parser(self) -> None:
        txt = (
            "# Docs\n"
            "- [Home](https://example.com/llms.txt)\n"
            "- [Guide](https://example.com/docs/guide)\n"
            "- [API](/docs/api/)\n"
            "See also https://example.com/changelog\n"
        )
        policy = LlmsTxtPolicy.from_text(txt)
        self.assertNotIn("/llms.txt", policy.linked_paths)
        self.assertTrue(policy.matches_linked_path("/docs/guide"))
        self.assertTrue(policy.matches_linked_path("/docs/api"))
        self.assertTrue(policy.matches_linked_path("/changelog"))

    def test_rule_count_at_least_16(self) -> None:
        self.assertGreaterEqual(len(RULES), 16)

    def test_acl001_spoofed_ua(self) -> None:
        log = _nginx_line("/", ip="203.0.113.5", ua="GPTBot/1.2")
        rep = analyze_text(log, ip_ranges_data={"GPTBot": ["192.0.2.0/24"]})
        self.assertIn("ACL001", [f.rule_id for f in rep.findings])
        self.assertEqual(rep.bot_stats[0].spoofed_ip_hits, 1)

    def test_acl002_robots_disallow_ignored(self) -> None:
        log = _nginx_line("/private/data", ua="GPTBot/1.2")
        rep = analyze_text(log, robots_text="User-agent: GPTBot\nDisallow: /private/\n")
        self.assertIn("ACL002", [f.rule_id for f in rep.findings])
        self.assertEqual(rep.bot_stats[0].disallowed_hits, 1)

    def test_acl003_sensitive_path_probing(self) -> None:
        log = _nginx_line("/.env", status=404) + _nginx_line("/wp-admin/login.php", status=404)
        rep = analyze_text(log)
        acl3 = [f for f in rep.findings if f.rule_id == "ACL003"]
        self.assertEqual(len(acl3), 1)
        self.assertEqual(acl3[0].count, 2)

    def test_acl004_high_403_silent_block(self) -> None:
        log = "".join(_nginx_line(f"/p{i}", status=403, ua="PerplexityBot/1.0") for i in range(5))
        rep = analyze_text(log)
        self.assertIn("ACL004", [f.rule_id for f in rep.findings])

    def test_acl005_rate_limiting_429(self) -> None:
        log = "".join(_nginx_line(f"/p{i}", status=429, ua="ClaudeBot/1.0") for i in range(5))
        rep = analyze_text(log)
        self.assertIn("ACL005", [f.rule_id for f in rep.findings])

    def test_acl006_crawl_storm(self) -> None:
        log = "".join(_nginx_line(f"/p{i}", ts="26/Dec/2026:10:00:05 +0000") for i in range(10))
        rep = analyze_text(log, storm_rpm=10)
        self.assertIn("ACL006", [f.rule_id for f in rep.findings])
        self.assertEqual(rep.bot_stats[0].peak_rpm, 10)

    def test_acl007_non_sitemap_paths_and_static_asset_exclusion(self) -> None:
        sm = '<urlset><url><loc>https://example.com/in-map</loc></url></urlset>'
        log = (
            _nginx_line("/in-map")
            + _nginx_line("/orphan-1")
            + _nginx_line("/orphan-2")
            + _nginx_line("/orphan-3")
            + _nginx_line("/orphan-4")
            + _nginx_line("/static/app.js")
        )
        rep = analyze_text(log, sitemap_text=sm)
        self.assertIn("ACL007", [f.rule_id for f in rep.findings])
        self.assertEqual(rep.bot_stats[0].non_sitemap_hits, 4)

    def test_acl008_and_acl009_llms_txt_checks(self) -> None:
        llms = "- [A](/a)\n- [B](/b)\n- [C](/c)\n- [D](/d)\n"
        log = _nginx_line("/unrelated")
        rep = analyze_text(log, llms_txt_text=llms)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("ACL008", ids)
        self.assertIn("ACL009", ids)

        log_ok = _nginx_line("/llms.txt") + _nginx_line("/a")
        rep_ok = analyze_text(log_ok, llms_txt_text=llms)
        ids_ok = {f.rule_id for f in rep_ok.findings}
        self.assertNotIn("ACL008", ids_ok)
        self.assertNotIn("ACL009", ids_ok)

    def test_acl010_high_404_rate(self) -> None:
        log = "".join(_nginx_line(f"/missing-{i}", status=404) for i in range(5))
        rep = analyze_text(log)
        self.assertIn("ACL010", [f.rule_id for f in rep.findings])

    def test_acl011_server_errors_5xx(self) -> None:
        log = "".join(_nginx_line(f"/err-{i}", status=502) for i in range(3))
        rep = analyze_text(log)
        self.assertIn("ACL011", [f.rule_id for f in rep.findings])

    def test_acl012_training_bot_without_explicit_robots_policy(self) -> None:
        robots = "User-agent: GPTBot\nAllow: /\n\nUser-agent: *\nAllow: /\n"
        log = (
            _nginx_line("/", ua="GPTBot/1.2")
            + _nginx_line("/", ua="ClaudeBot/1.0")
            + _nginx_line("/", ua="PerplexityBot/1.0")
        )
        rep = analyze_text(log, robots_text=robots)
        acl12 = [f for f in rep.findings if f.rule_id == "ACL012"]
        self.assertEqual(len(acl12), 1)
        self.assertEqual(acl12[0].bot, "ClaudeBot")

    def test_acl013_excessive_3xx_redirects(self) -> None:
        log = "".join(_nginx_line(f"/old-{i}", status=301) for i in range(5))
        rep = analyze_text(log)
        self.assertIn("ACL013", [f.rule_id for f in rep.findings])

    def test_acl014_training_bandwidth_share(self) -> None:
        log = "".join(_nginx_line(f"/p{i}", ua="Bytespider", size=50000) for i in range(10))
        log += _nginx_line("/a", ua="PerplexityBot/1.0", size=1000)
        rep = analyze_text(log)
        self.assertIn("ACL014", [f.rule_id for f in rep.findings])

    def test_acl015_query_trap_and_acl016_non_get(self) -> None:
        log = "".join(_nginx_line(f"/search?page={i}&sort=asc", method="POST") for i in range(5))
        rep = analyze_text(log)
        ids = {f.rule_id for f in rep.findings}
        self.assertIn("ACL015", ids)
        self.assertIn("ACL016", ids)


if __name__ == "__main__":
    unittest.main()
