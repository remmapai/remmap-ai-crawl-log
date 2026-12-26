"""Unit tests for streaming multi-format log parsers and IP privacy."""

from __future__ import annotations

import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path

from remmap_ai_crawl_log.parsers import (
    IPPrivacy,
    detect_format_from_sample,
    discover_log_files,
    iter_file,
    iter_stream,
)


class TestParsers(unittest.TestCase):
    def test_nginx_combined_log(self) -> None:
        line = (
            '192.0.2.10 - - [26/Dec/2026:10:00:01 +0000] '
            '"GET /docs/api?v=2 HTTP/1.1" 200 4096 "https://example.com/" '
            '"Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"\n'
        )
        meta: dict = {}
        entries = list(iter_stream(io.StringIO(line), stats_out=meta))
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.path, "/docs/api")
        self.assertEqual(e.query, "v=2")
        self.assertEqual(e.status, 200)
        self.assertEqual(e.bytes_sent, 4096)
        self.assertIn("GPTBot", e.user_agent)
        self.assertEqual(e.referer, "https://example.com/")
        self.assertIsNotNone(e.timestamp)
        self.assertEqual(meta["format"], "nginx")
        self.assertEqual(meta["parsed_entries"], 1)

    def test_apache_common_log_format(self) -> None:
        line = '198.51.100.5 - frank [26/Dec/2026:10:05:00 +0000] "HEAD /health HTTP/1.1" 204 -\n'
        entries = list(iter_stream(io.StringIO(line), input_format="apache"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].method, "HEAD")
        self.assertEqual(entries[0].path, "/health")
        self.assertEqual(entries[0].status, 204)
        self.assertEqual(entries[0].bytes_sent, 0)
        self.assertEqual(entries[0].user_agent, "")
        self.assertEqual(entries[0].log_format, "apache")

    def test_ipv6_nginx_log(self) -> None:
        line = '2001:db8::42 - - [26/Dec/2026:10:00:01 +0000] "GET / HTTP/2.0" 200 128 "-" "ClaudeBot/1.0"\n'
        priv = IPPrivacy("keep")
        entries = list(iter_stream(io.StringIO(line), privacy=priv))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].client_ip, "2001:db8::42")

    def test_cloudflare_ndjson(self) -> None:
        lines = (
            json.dumps(
                {
                    "ClientIP": "192.0.2.15",
                    "ClientRequestHost": "example.com",
                    "ClientRequestMethod": "GET",
                    "ClientRequestURI": "/blog?page=3",
                    "ClientRequestUserAgent": "PerplexityBot/1.0",
                    "EdgeResponseStatus": 200,
                    "EdgeResponseBytes": 2048,
                    "EdgeStartTimestamp": "2026-12-26T10:01:00Z",
                }
            )
            + "\n"
            + json.dumps(
                {
                    "ClientIP": "192.0.2.16",
                    "ClientRequestMethod": "POST",
                    "ClientRequestPath": "/api/search",
                    "ClientRequestQuery": "?q=test",
                    "ClientRequestUserAgent": "OAI-SearchBot/1.0",
                    "EdgeResponseStatus": 403,
                    "EdgeResponseBytes": 512,
                    "EdgeStartTimestamp": 1766743265000000000,
                }
            )
            + "\n"
        )
        meta: dict = {}
        entries = list(iter_stream(io.StringIO(lines), stats_out=meta))
        self.assertEqual(len(entries), 2)
        self.assertEqual(meta["format"], "cloudflare")
        self.assertEqual(entries[0].path, "/blog")
        self.assertEqual(entries[0].query, "page=3")
        self.assertEqual(entries[1].method, "POST")
        self.assertEqual(entries[1].query, "q=test")
        self.assertIsNotNone(entries[1].timestamp)

    def test_cloudflare_json_array(self) -> None:
        arr = json.dumps(
            [
                {
                    "ClientIP": "192.0.2.20",
                    "ClientRequestURI": "/llms.txt",
                    "ClientRequestUserAgent": "Claude-Web/1.0",
                    "EdgeResponseStatus": 200,
                    "EdgeResponseBytes": 900,
                    "EdgeStartTimestamp": 1766743265000,
                }
            ]
        )
        entries = list(iter_stream(io.StringIO(arr)))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].path, "/llms.txt")
        self.assertEqual(entries[0].log_format, "cloudflare")

    def test_cloudfront_tsv_with_encoded_ua(self) -> None:
        tsv = (
            "#Version: 1.0\n"
            "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query\n"
            "2026-12-26\t10:02:01\tIAD89-P1\t4096\t192.0.2.18\tGET\texample.com\t/docs\t200\t-\tMozilla/5.0%2520(compatible;%2520Amazonbot/0.1)\tlang=en\n"
        )
        meta: dict = {}
        entries = list(iter_stream(io.StringIO(tsv), stats_out=meta))
        self.assertEqual(len(entries), 1)
        self.assertEqual(meta["format"], "cloudfront")
        self.assertEqual(entries[0].user_agent, "Mozilla/5.0 (compatible; Amazonbot/0.1)")
        self.assertEqual(entries[0].query, "lang=en")
        self.assertEqual(entries[0].host, "example.com")

    def test_cloudfront_custom_field_order(self) -> None:
        tsv = (
            "#Fields: c-ip date time cs-method cs-uri-stem sc-status sc-bytes cs(User-Agent) cs(Host)\n"
            "192.0.2.19\t2026-12-26\t11:00:00\tGET\t/about\t200\t1024\tYouBot/1.0\texample.com\n"
        )
        entries = list(iter_stream(io.StringIO(tsv), input_format="cloudfront"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].path, "/about")
        self.assertEqual(entries[0].user_agent, "YouBot/1.0")

    def test_gzip_nginx_file(self) -> None:
        line = '192.0.2.10 - - [26/Dec/2026:10:00:01 +0000] "GET /gz-test HTTP/1.1" 200 100 "-" "GPTBot/1.2"\n'
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "access.log.gz"
            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                fh.write(line)
            entries = list(iter_file(gz_path))
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].path, "/gz-test")

    def test_gzip_cloudflare_file(self) -> None:
        rec = json.dumps(
            {
                "ClientIP": "192.0.2.33",
                "ClientRequestURI": "/cf-gz",
                "ClientRequestUserAgent": "CCBot/2.0",
                "EdgeResponseStatus": 200,
                "EdgeResponseBytes": 500,
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "cf.ndjson.gz"
            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                fh.write(rec + "\n")
            entries = list(iter_file(gz_path))
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0].path, "/cf-gz")

    def test_discover_log_files_directory_and_hidden_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.log").write_text("", encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub" / "b.ndjson.gz").write_bytes(b"")
            (root / ".hidden").mkdir()
            (root / ".hidden" / "c.log").write_text("", encoding="utf-8")
            (root / "notes.md").write_text("# hi", encoding="utf-8")
            found = discover_log_files([root])
            names = [p.name for p in found]
            self.assertEqual(names, ["a.log", "b.ndjson.gz"])

    def test_discover_missing_path_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            discover_log_files(["/nonexistent/path/to/log.log"])

    def test_detect_format_from_sample(self) -> None:
        self.assertEqual(detect_format_from_sample(["#Version: 1.0\n"]), "cloudfront")
        self.assertEqual(detect_format_from_sample(['{"ClientIP":"1.2.3.4"}\n']), "cloudflare")
        self.assertEqual(
            detect_format_from_sample(['192.0.2.1 - - [26/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 10\n']),
            "nginx",
        )

    def test_malformed_lines_counted_as_parse_errors(self) -> None:
        text = (
            "not a valid log line\n"
            '192.0.2.10 - - [26/Dec/2026:10:00:01 +0000] "GET /ok HTTP/1.1" 200 50 "-" "GPTBot/1.0"\n'
            "also broken\n"
        )
        meta: dict = {}
        entries = list(iter_stream(io.StringIO(text), stats_out=meta))
        self.assertEqual(len(entries), 1)
        self.assertEqual(meta["parse_errors"], 2)
        self.assertEqual(meta["total_lines"], 3)

    def test_ip_privacy_hash_mode(self) -> None:
        p1 = IPPrivacy("hash")
        p2 = IPPrivacy("hash")
        h1a = p1.sanitize("192.0.2.99")
        h1b = p1.sanitize("192.0.2.99")
        h2 = p2.sanitize("192.0.2.99")
        self.assertTrue(h1a.startswith("sha256:"))
        self.assertEqual(h1a, h1b)
        self.assertNotEqual(h1a, h2)
        self.assertNotIn("192.0.2.99", h1a)

    def test_ip_privacy_drop_and_keep_modes(self) -> None:
        self.assertEqual(IPPrivacy("drop").sanitize("192.0.2.99"), "")
        self.assertEqual(IPPrivacy("keep").sanitize("192.0.2.99"), "192.0.2.99")

    def test_ip_privacy_invalid_mode(self) -> None:
        with self.assertRaises(ValueError):
            IPPrivacy("invalid")


if __name__ == "__main__":
    unittest.main()
