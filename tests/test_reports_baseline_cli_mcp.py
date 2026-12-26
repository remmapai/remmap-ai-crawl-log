"""Unit tests for report formatters, baselines, CLI, and MCP stdio server."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_ai_crawl_log.baseline import filter_baseline, load_baseline, write_baseline
from remmap_ai_crawl_log.cli import main as cli_main
from remmap_ai_crawl_log.mcp_server import handle_request, run_stdio_server
from remmap_ai_crawl_log.report import (
    format_csv,
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from remmap_ai_crawl_log.rules import analyze_text

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples"


class TestReportsBaselineCliMcp(unittest.TestCase):
    def _sample_report(self):
        log = (
            '203.0.113.55 - - [26/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 162 "-" "GPTBot/1.2"\n'
            '192.0.2.10 - - [26/Dec/2026:10:00:02 +0000] "GET /docs/<script> HTTP/1.1" 200 1024 "-" "PerplexityBot/1.0"\n'
        )
        return analyze_text(
            log,
            robots_text="User-agent: GPTBot\nDisallow: /\n",
            ip_ranges_data={"GPTBot": ["192.0.2.0/24"]},
        )

    def test_format_text(self) -> None:
        txt = format_text(self._sample_report())
        self.assertIn("remmap-ai-crawl-log", txt)
        self.assertIn("GPTBot", txt)
        self.assertIn("ACL001", txt)
        self.assertIn("ACL003", txt)

    def test_format_json(self) -> None:
        data = json.loads(format_json(self._sample_report()))
        self.assertEqual(data["tool"], "remmap-ai-crawl-log")
        self.assertEqual(data["summary"]["unique_ai_bots"], 2)
        self.assertGreaterEqual(len(data["findings"]), 2)

    def test_format_markdown(self) -> None:
        md = format_markdown(self._sample_report())
        self.assertIn("# AI Crawler Log Analysis", md)
        self.assertIn("| Bot | Vendor |", md)
        self.assertIn("`ACL001`", md)

    def test_format_html_standalone_and_escaped(self) -> None:
        html_out = format_html(self._sample_report())
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertNotIn("<script", html_out.lower())
        self.assertNotIn("cdn.", html_out.lower())
        self.assertIn("&lt;script&gt;", html_out)

    def test_format_csv(self) -> None:
        csv_out = format_csv(self._sample_report())
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual(
            set(rows[0].keys()),
            {"rule_id", "severity", "bot", "category", "target", "count", "message", "remediation"},
        )

    def test_format_sarif_2_1_0(self) -> None:
        sarif = json.loads(format_sarif(self._sample_report()))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "remmap-ai-crawl-log")
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 2)
        self.assertGreaterEqual(len(run["results"]), 2)
        self.assertIn("primaryLocationLineHash", run["results"][0]["partialFingerprints"])

    def test_baseline_write_load_filter(self) -> None:
        rep = self._sample_report()
        with tempfile.TemporaryDirectory() as tmp:
            bp = Path(tmp) / "baseline.json"
            write_baseline(bp, rep.findings)
            fps = load_baseline(bp)
            kept, suppressed = filter_baseline(rep.findings, fps)
            self.assertEqual(kept, [])
            self.assertEqual(suppressed, len(rep.findings))

    def test_cli_list_bots_and_rules(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["list-bots", "--category", "search", "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(all(b["category"] == "search" for b in data["bots"]))

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["list-rules", "--format", "json"])
        self.assertEqual(rc2, 0)
        self.assertGreaterEqual(len(json.loads(buf2.getvalue())["rules"]), 16)

    def test_cli_analyze_examples_and_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_sarif = Path(tmp) / "out.sarif"
            rc = cli_main(
                [
                    "analyze",
                    str(EXAMPLES / "nginx-sample.log"),
                    "--robots",
                    str(EXAMPLES / "robots.txt"),
                    "--sitemap",
                    str(EXAMPLES / "sitemap.xml"),
                    "--llms-txt",
                    str(EXAMPLES / "llms.txt"),
                    "--ip-ranges",
                    str(EXAMPLES / "ip-ranges.json"),
                    "--format",
                    "sarif",
                    "--output",
                    str(out_sarif),
                    "--fail-on",
                    "error",
                ]
            )
            self.assertEqual(rc, 1)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")

            rc_none = cli_main(
                [
                    "analyze",
                    str(EXAMPLES / "nginx-sample.log"),
                    "--format",
                    "json",
                    "--output",
                    str(Path(tmp) / "out.json"),
                    "--fail-on",
                    "none",
                ]
            )
            self.assertEqual(rc_none, 0)

    def test_cli_baseline_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bp = Path(tmp) / "base.json"
            out = Path(tmp) / "rep.json"
            cli_main(
                [
                    "analyze",
                    str(EXAMPLES / "nginx-sample.log"),
                    "--robots",
                    str(EXAMPLES / "robots.txt"),
                    "--write-baseline",
                    str(bp),
                    "--output",
                    str(out),
                    "--fail-on",
                    "none",
                ]
            )
            rc = cli_main(
                [
                    "analyze",
                    str(EXAMPLES / "nginx-sample.log"),
                    "--robots",
                    str(EXAMPLES / "robots.txt"),
                    "--baseline",
                    str(bp),
                    "--format",
                    "json",
                    "--output",
                    str(out),
                    "--fail-on",
                    "info",
                ]
            )
            self.assertEqual(rc, 0)
            rep = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(rep["findings"], [])
            self.assertGreater(rep["summary"]["baseline_suppressed"], 0)

    def test_cli_missing_file_returns_2(self) -> None:
        rc = cli_main(["analyze", "/no/such/file.log"])
        self.assertEqual(rc, 2)

    def test_mcp_protocol_lifecycle(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-ai-crawl-log")
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"], {})
        tools = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertEqual(
            names,
            {
                "analyze_crawl_log_text",
                "analyze_crawl_log_file",
                "list_ai_bots",
                "match_user_agent",
                "list_audit_rules",
            },
        )

    def test_mcp_analyze_text_and_file_and_registry(self) -> None:
        r1 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "analyze_crawl_log_text",
                    "arguments": {
                        "log_text": '192.0.2.10 - - [26/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 100 "-" "GPTBot/1.2"\n'
                    },
                },
            }
        )
        self.assertFalse(r1["result"]["isError"])
        body1 = json.loads(r1["result"]["content"][0]["text"])
        self.assertEqual(body1["summary"]["ai_bot_requests"], 1)

        r2 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "analyze_crawl_log_file",
                    "arguments": {"path": str(EXAMPLES / "cloudflare-logpush.ndjson")},
                },
            }
        )
        self.assertFalse(r2["result"]["isError"])
        body2 = json.loads(r2["result"]["content"][0]["text"])
        self.assertEqual(body2["summary"]["ai_bot_requests"], 2)

        r3 = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "match_user_agent",
                    "arguments": {
                        "user_agent": "GPTBot/1.2",
                        "client_ip": "192.0.2.10",
                        "ip_ranges": {"GPTBot": ["192.0.2.0/24"]},
                    },
                },
            }
        )
        body3 = json.loads(r3["result"]["content"][0]["text"])
        self.assertTrue(body3["matched"])
        self.assertTrue(body3["ip_verified"])

    def test_mcp_stdio_loop_and_errors(self) -> None:
        in_buf = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_ai_bots", "arguments": {}}})
            + "\n"
            + "{bad json\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"})
            + "\n"
        )
        out_buf = io.StringIO()
        rc = run_stdio_server(in_buf, out_buf)
        self.assertEqual(rc, 0)
        lines = [json.loads(l) for l in out_buf.getvalue().splitlines() if l.strip()]
        self.assertEqual(len(lines), 3)
        self.assertFalse(lines[0]["result"]["isError"])
        self.assertEqual(lines[1]["error"]["code"], -32700)
        self.assertEqual(lines[2]["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
