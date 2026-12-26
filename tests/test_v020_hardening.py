"""Adversarial regression tests for the v0.2.0 hardening pass."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from remmap_ai_crawl_log.cli import main as cli_main
from remmap_ai_crawl_log.export_waf import render_waf_export
from remmap_ai_crawl_log.parsers import detect_format_from_sample, iter_stream
from remmap_ai_crawl_log.paths import normalize_path, traversal_reasons
from remmap_ai_crawl_log.ranges import load_bundled_ranges
from remmap_ai_crawl_log.rdns import ReverseDnsVerifier
from remmap_ai_crawl_log.rules import RULES, analyze_files, analyze_text

GPTBOT = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ALB = (
    'https 2026-12-26T10:00:01.123456Z app/my-loadbalancer/50dc6c495c0c9188 203.0.113.9:51234 '
    '10.0.0.1:80 0.000 0.001 0.000 404 404 0 162 "GET https://example.com:443/%2eenv HTTP/1.1" '
    f'"{GPTBOT}" ECDHE TLSv1.2 arn:aws:x "Root=1-abc" "example.com" "arn:aws:acm" 0 '
    '2026-12-26T10:00:01.000000Z "forward" "-" "-" "10.0.0.1:80" "404" "-" "-"\n'
)
S3 = (
    "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be example-bucket "
    '[26/Dec/2026:10:00:01 +0000] 203.0.113.9 - 3E57427F3EXAMPLE REST.GET.OBJECT .env '
    f'"GET /.env HTTP/1.1" 404 NoSuchKey 162 - 12 - "-" "{GPTBOT}" - - - - - - - -\n'
)
HAPROXY = (
    "Dec 26 10:00:01 lb haproxy[1234]: 203.0.113.9:43210 [26/Dec/2026:10:00:01.123] fe be/srv "
    f'0/0/0/1/2 404 162 - - ---- 1/1/0/0/0 0/0 {{{GPTBOT}}} {{}} "GET /%2eenv HTTP/1.1"\n'
)
IIS = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Version: 1.0\n"
    "#Date: 2026-12-26 10:00:00\n"
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n"
    "2026-12-26 10:00:01 192.0.2.1 GET /.env - 80 - 203.0.113.9 Mozilla/5.0+(compatible;+GPTBot/1.2) - 404 0 2 15\n"
)
ENVOY_TEXT = (
    '[2026-12-26T10:00:01.123Z] "GET /%2eenv HTTP/1.1" 404 - 0 162 5 4 "203.0.113.9" '
    f'"{GPTBOT}" "req-1" "example.com" "10.0.0.1:80"\n'
)
ENVOY_JSON = json.dumps({
    "start_time": "2026-12-26T10:00:00Z",
    "method": "GET",
    "path": "/%2eenv",
    "response_code": 404,
    "user_agent": GPTBOT,
    "x_forwarded_for": "203.0.113.1",
}) + "\n"
FASTLY = json.dumps({
    "timestamp": "2026-12-26T10:00:00Z",
    "client_ip": "203.0.113.9",
    "request_method": "GET",
    "url": "https://example.com/.env",
    "response_status": 404,
    "user_agent": GPTBOT,
}) + "\n"
AKAMAI = json.dumps({
    "cliIP": "203.0.113.9",
    "reqMethod": "GET",
    "reqPath": "/%2eenv",
    "statusCode": "404",
    "UA": GPTBOT,
    "reqTimeSec": "1766743201",
}) + "\n"


def _nginx(path: str, ua: str = GPTBOT, ip: str = "203.0.113.9", status: int = 404, sec: int = 1) -> str:
    return (
        f'{ip} - - [26/Dec/2026:10:00:{sec:02d} +0000] "GET {path} HTTP/1.1" '
        f'{status} 100 "-" "{ua}"\n'
    )


def _rules(report) -> set[str]:
    return {f.rule_id for f in report.findings}


class TestUnparsedFormatWarning(unittest.TestCase):
    def test_unrecognized_non_empty_log_emits_acl017(self) -> None:
        rep = analyze_text("this is not an access log\nstill not a log\n")
        self.assertEqual(rep.parsed_entries, 0)
        self.assertIn("ACL017", _rules(rep))

    def test_majority_parse_errors_emits_acl017(self) -> None:
        text = _nginx("/") + "garbage line one\n" + "garbage line two\n"
        rep = analyze_text(text)
        self.assertIn("ACL017", _rules(rep))

    def test_clean_supported_log_has_no_acl017(self) -> None:
        rep = analyze_text(_nginx("/docs", status=200))
        self.assertNotIn("ACL017", _rules(rep))

    def test_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "junk.log"
            path.write_text("not a log\n", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc_default = cli_main(["analyze", str(path), "--format", "json"])
                rc_strict = cli_main(["analyze", str(path), "--format", "json", "--strict"])
            self.assertEqual(rc_default, 0)
            self.assertEqual(rc_strict, 1)


class TestProductionFormats(unittest.TestCase):
    def _check(self, text: str, expected_format: str) -> None:
        rep = analyze_text(text)
        self.assertEqual(rep.files[0]["format"], expected_format, text[:80])
        self.assertGreaterEqual(rep.parsed_entries, 1)
        self.assertNotIn("ACL017", _rules(rep))
        self.assertIn("ACL003", _rules(rep))

    def test_alb(self) -> None:
        self._check(ALB, "alb")

    def test_s3(self) -> None:
        self._check(S3, "s3")

    def test_haproxy(self) -> None:
        self._check(HAPROXY, "haproxy")

    def test_iis(self) -> None:
        self._check(IIS, "iis")

    def test_envoy_text(self) -> None:
        self._check(ENVOY_TEXT, "envoy")

    def test_envoy_json(self) -> None:
        self._check(ENVOY_JSON, "envoy")

    def test_fastly_json(self) -> None:
        self._check(FASTLY, "fastly")

    def test_akamai_json(self) -> None:
        self._check(AKAMAI, "akamai")

    def test_detect_helpers(self) -> None:
        self.assertEqual(detect_format_from_sample([ALB]), "alb")
        self.assertEqual(detect_format_from_sample([ENVOY_TEXT]), "envoy")
        stats: dict = {}
        entries = list(iter_stream(io.StringIO(HAPROXY), stats_out=stats))
        self.assertEqual(entries[0].user_agent, GPTBOT)
        self.assertEqual(entries[0].raw_ip, "203.0.113.9")


class TestEncodedPathBypasses(unittest.TestCase):
    def test_percent_encoded_env(self) -> None:
        self.assertIn("ACL003", _rules(analyze_text(_nginx("/%2eenv"))))

    def test_double_encoded_env(self) -> None:
        self.assertIn("ACL003", _rules(analyze_text(_nginx("/%252eenv"))))

    def test_encoded_dotdot(self) -> None:
        self.assertIn("ACL018", _rules(analyze_text(_nginx("/%2e%2e/"))))

    def test_mixed_encoded_slash_traversal(self) -> None:
        found = _rules(analyze_text(_nginx("/..%2f..")))
        self.assertIn("ACL018", found)

    def test_encoded_aws_credentials(self) -> None:
        self.assertIn("ACL003", _rules(analyze_text(_nginx("/%2eaws/credentials"))))

    def test_dot_segment_normalization(self) -> None:
        self.assertEqual(normalize_path("/public/../.env"), "/.env")
        self.assertIn("ACL003", _rules(analyze_text(_nginx("/public/../.env"))))

    def test_plain_env_is_not_traversal(self) -> None:
        self.assertEqual(traversal_reasons("/.env"), [])
        self.assertNotIn("ACL018", _rules(analyze_text(_nginx("/.env"))))


class TestDisguisedScraper(unittest.TestCase):
    def _cf(self, ip: str, path: str, score: int = 4, ja4: str = "t13d1516h2_abc", sec: int = 1) -> str:
        return json.dumps({
            "ClientIP": ip,
            "ClientRequestMethod": "GET",
            "ClientRequestURI": path,
            "ClientRequestUserAgent": BROWSER,
            "EdgeResponseStatus": 200,
            "BotScore": score,
            "JA4": ja4,
            "JA3Hash": "abc123",
            "ClientASN": 64500,
            "EdgeStartTimestamp": f"2026-12-26T10:00:{sec:02d}Z",
        })

    def test_low_botscore_browser_scraper(self) -> None:
        text = "\n".join(self._cf("198.51.100.10", f"/articles/item-{i}", sec=i) for i in range(12)) + "\n"
        rep = analyze_text(text)
        self.assertIn("ACL019", _rules(rep))
        finding = next(f for f in rep.findings if f.rule_id == "ACL019")
        self.assertIn("low Cloudflare BotScore", finding.evidence["signals"])
        self.assertEqual(finding.evidence["ja4"], ["t13d1516h2_abc"])

    def test_residential_proxy_shared_ja4(self) -> None:
        text = "\n".join(
            self._cf(f"198.51.100.{10 + (i % 4)}", f"/articles/item-{i}", sec=i) for i in range(12)
        ) + "\n"
        rep = analyze_text(text)
        self.assertIn("ACL019", _rules(rep))

    def test_normal_browser_with_assets_not_flagged(self) -> None:
        rows = []
        for i, path in enumerate(["/", "/style.css", "/app.js", "/logo.png", "/about"]):
            rows.append(self._cf("198.51.100.77", path, score=90, sec=i))
        rep = analyze_text("\n".join(rows) + "\n")
        self.assertNotIn("ACL019", _rules(rep))


class TestHoneypotAndExports(unittest.TestCase):
    def test_honeypot_hit_any_client(self) -> None:
        rep = analyze_text(_nginx("/trap-admin", ua=BROWSER), honeypot_paths=["/trap-admin"])
        self.assertIn("ACL020", _rules(rep))
        self.assertIn("203.0.113.9", getattr(rep, "block_ips"))

    def test_honeypot_encoded_hit(self) -> None:
        rep = analyze_text(_nginx("/trap%2dadmin", ua=BROWSER), honeypot_paths=["/trap-admin"])
        # %2d is '-', so decoding should still match the trap.
        self.assertIn("ACL020", _rules(rep))

    def test_export_formats(self) -> None:
        for kind in ("cloudflare", "nginx", "nftables", "robots"):
            rendered = render_waf_export(
                kind,
                ips=["203.0.113.9", "2001:db8::1"],
                user_agents=["GPTBot"],
                honeypot_paths=["/trap-admin"],
            )
            self.assertTrue(rendered.strip())
            if kind == "cloudflare":
                self.assertIn("ip.src in", rendered)
                self.assertIn("GPTBot", rendered)
            elif kind == "nginx":
                self.assertIn("deny 203.0.113.9;", rendered)
            elif kind == "nftables":
                self.assertIn("abusive_ipv4", rendered)
                self.assertIn("203.0.113.9", rendered)
            else:
                self.assertIn("User-agent: GPTBot", rendered)
                self.assertIn("Disallow: /", rendered)

    def test_cli_export_waf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "a.log"
            log.write_text(_nginx("/trap-admin", ua=BROWSER), encoding="utf-8")
            for kind in ("cloudflare", "nginx", "nftables", "robots"):
                export = Path(tmp) / f"{kind}.txt"
                report = Path(tmp) / f"{kind}.json"
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rc = cli_main([
                        "analyze", str(log),
                        "--honeypot-paths", "/trap-admin",
                        "--export-waf", kind,
                        "--export-waf-output", str(export),
                        "--format", "json",
                        "--output", str(report),
                        "--fail-on", "none",
                    ])
                self.assertEqual(rc, 0)
                body = export.read_text(encoding="utf-8")
                self.assertIn("203.0.113.9" if kind != "robots" else "trap-admin", body)


class TestRdnsAndBundledRanges(unittest.TestCase):
    def test_rdns_failure_flags_spoof(self) -> None:
        def resolver(ip: str) -> tuple[str, bool]:
            return "scanner.example.net", True

        verifier = ReverseDnsVerifier(resolver=resolver)
        rep = analyze_text(_nginx("/", ip="203.0.113.9"), rdns_verifier=verifier)
        self.assertIn("ACL021", _rules(rep))

    def test_rdns_official_host_passes(self) -> None:
        def resolver(ip: str) -> tuple[str, bool]:
            return "crawl-1.gptbot.openai.com", True

        verifier = ReverseDnsVerifier(resolver=resolver)
        rep = analyze_text(_nginx("/", ip="203.0.113.9"), rdns_verifier=verifier)
        self.assertNotIn("ACL021", _rules(rep))

    def test_rdns_off_by_default(self) -> None:
        rep = analyze_text(_nginx("/"))
        self.assertNotIn("ACL021", _rules(rep))

    def test_bundled_snapshot_loads(self) -> None:
        data = load_bundled_ranges()
        self.assertIn("GPTBot", data)
        self.assertGreater(len(data["GPTBot"]), 0)
        self.assertIn("ClaudeBot", data)

    def test_bundled_ranges_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "a.log"
            log.write_text(_nginx("/", ip="203.0.113.9"), encoding="utf-8")
            out = Path(tmp) / "r.json"
            with redirect_stdout(io.StringIO()):
                cli_main(["analyze", str(log), "--bundled-ranges", "--format", "json", "--output", str(out), "--fail-on", "none"])
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("ACL001", {f["rule_id"] for f in rep["findings"]})

    def test_rule_count(self) -> None:
        self.assertEqual(len(RULES), 21)
        self.assertIn("ACL021", RULES)


if __name__ == "__main__":
    unittest.main()
