"""Command-line interface for remmap-ai-crawl-log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .baseline import filter_baseline, load_baseline, write_baseline
from .mcp_server import run_stdio_server
from .parsers import SUPPORTED_FORMATS
from .registry import BOT_REGISTRY, REGISTRY_VERSION
from .report import OUTPUT_FORMATS, render_report
from .rules import RULES, analyze_files

_SEVERITY_ORDER = {"none": 99, "never": 99, "error": 3, "warning": 2, "info": 1}
_FINDING_RANK = {"error": 3, "warning": 2, "info": 1}


def _should_fail(findings_severities: list[str], fail_on: str) -> bool:
    threshold = _SEVERITY_ORDER.get(fail_on, 3)
    if threshold >= 99:
        return False
    return any(_FINDING_RANK.get(s, 0) >= threshold for s in findings_severities)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-ai-crawl-log",
        description="Zero-dependency offline AI crawler log analyzer for nginx, Apache, Cloudflare Logpush, and AWS CloudFront logs.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-ai-crawl-log {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Run the offline stdio MCP server")

    sub = parser.add_subparsers(dest="command")

    p_analyze = sub.add_parser("analyze", help="Analyze one or more log files or directories")
    p_analyze.add_argument("paths", nargs="+", help="Log file(s) (.log, .ndjson, .tsv, .gz) or directories")
    p_analyze.add_argument(
        "--input-format",
        choices=SUPPORTED_FORMATS,
        default="auto",
        help="Input log format (default: auto)",
    )
    p_analyze.add_argument(
        "--format",
        dest="output_format",
        choices=OUTPUT_FORMATS,
        default="text",
        help="Report output format (default: text)",
    )
    p_analyze.add_argument("--output", "-o", help="Write report to file instead of stdout")
    p_analyze.add_argument("--robots", help="Path to robots.txt for Disallow cross-check")
    p_analyze.add_argument("--sitemap", help="Path to sitemap.xml (.xml or .xml.gz) for crawl budget cross-check")
    p_analyze.add_argument("--llms-txt", help="Path to llms.txt for AI discovery cross-check")
    p_analyze.add_argument("--ip-ranges", help="Path to JSON file mapping bot names to official CIDR ranges")
    p_analyze.add_argument(
        "--ip-mode",
        choices=("hash", "drop"),
        default="hash",
        help="Default client IP privacy mode: hash (per-run salted SHA-256) or drop (default: hash)",
    )
    p_analyze.add_argument(
        "--keep-ips",
        action="store_true",
        help="Retain raw client IPs in memory/evidence (disabled by default for privacy)",
    )
    p_analyze.add_argument(
        "--storm-rpm",
        type=int,
        default=60,
        help="Requests-per-minute threshold for ACL006 crawl storm detection (default: 60)",
    )
    p_analyze.add_argument("--baseline", help="Path to baseline JSON file to suppress known findings")
    p_analyze.add_argument("--write-baseline", help="Write current findings to a baseline JSON file")
    p_analyze.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none", "never"),
        default="error",
        help="Minimum severity to exit non-zero (default: error)",
    )

    p_bots = sub.add_parser("list-bots", help="List known AI crawlers in the versioned registry")
    p_bots.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")
    p_bots.add_argument("--category", choices=("training", "search", "user-fetch", "scraper"), default=None)

    p_rules = sub.add_parser("list-rules", help="List all audit rules (ACL001-ACL016)")
    p_rules.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")

    sub.add_parser("mcp", help="Run the offline stdio MCP server")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.mcp or args.command == "mcp":
        return run_stdio_server()

    if args.command == "list-bots":
        bots = [b for b in BOT_REGISTRY if args.category is None or b.category == args.category]
        if args.output_format == "json":
            print(json.dumps({"registry_version": REGISTRY_VERSION, "bots": [b.to_dict() for b in bots]}, indent=2))
        else:
            print(f"remmap-ai-crawl-log bot registry {REGISTRY_VERSION} ({len(bots)} bots):")
            for b in bots:
                print(f"  {b.name:22s} {b.vendor:14s} [{b.category:10s}] {b.description}")
        return 0

    if args.command == "list-rules":
        rules = [RULES[k] for k in sorted(RULES)]
        if args.output_format == "json":
            print(json.dumps({"rules": [r.to_dict() for r in rules]}, indent=2))
        else:
            print(f"remmap-ai-crawl-log rules ({len(rules)}):")
            for r in rules:
                print(f"  {r.id}  {r.severity.upper():7s}  [{r.category:12s}]  {r.title}")
        return 0

    if args.command == "analyze":
        ip_mode = "keep" if args.keep_ips else args.ip_mode
        try:
            report = analyze_files(
                args.paths,
                input_format=args.input_format,
                ip_mode=ip_mode,
                robots_path=args.robots,
                sitemap_path=args.sitemap,
                llms_txt_path=args.llms_txt,
                ip_ranges_path=args.ip_ranges,
                storm_rpm=args.storm_rpm,
            )
            if args.write_baseline:
                write_baseline(args.write_baseline, report.findings)
            if args.baseline:
                fps = load_baseline(args.baseline)
                kept, suppressed = filter_baseline(report.findings, fps)
                report.findings = kept
                report.baseline_suppressed = suppressed
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        rendered = render_report(report, args.output_format)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        return 1 if _should_fail([f.severity for f in report.findings], args.fail_on) else 0

    parser.print_help()
    return 0
