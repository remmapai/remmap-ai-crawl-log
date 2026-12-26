"""Command-line interface for remmap-ai-crawl-log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .baseline import filter_baseline, load_baseline, write_baseline
from .export_waf import render_waf_export
from .ranges import fetch_official_ranges, load_bundled_ranges
from .rdns import ReverseDnsVerifier
from .mcp_server import run_stdio_server
from .parsers import SUPPORTED_FORMATS
from .registry import BOT_REGISTRY, REGISTRY_VERSION
from .report import OUTPUT_FORMATS, render_report
from .rules import RULES, analyze_files, load_honeypot_paths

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
        description="Zero-dependency offline AI crawler log analyzer for nginx, Apache, Cloudflare Logpush, AWS CloudFront, ALB, S3, HAProxy, IIS, Envoy, Fastly, and Akamai logs.",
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
        "--strict",
        action="store_true",
        help="Exit non-zero when a log source is unrecognized or mostly unparsed (ACL017)",
    )
    p_analyze.add_argument(
        "--honeypot-paths",
        action="append",
        default=[],
        metavar="PATHS",
        help="Trap URLs to flag (comma-separated list and/or a file with one path per line); repeatable",
    )
    p_analyze.add_argument(
        "--export-waf",
        choices=("cloudflare", "nginx", "nftables", "robots"),
        default=None,
        help="Generate block rules for spoofed or abusive crawlers",
    )
    p_analyze.add_argument(
        "--export-waf-output",
        default=None,
        help="Write --export-waf output to this file (default: stdout if --output is set, otherwise remmap-export-waf.txt)",
    )
    p_analyze.add_argument(
        "--verify-rdns",
        action="store_true",
        help="Optional network check: forward-confirmed reverse DNS for declared crawler IPs (off by default)",
    )
    p_analyze.add_argument(
        "--bundled-ranges",
        action="store_true",
        help="Verify declared crawler IPs against the bundled snapshot of officially published ranges",
    )
    p_analyze.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "none", "never"),
        default="error",
        help="Minimum severity to exit non-zero (default: error)",
    )

    p_bots = sub.add_parser("list-bots", help="List known AI crawlers in the versioned registry")
    p_bots.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")
    p_bots.add_argument("--category", choices=("training", "search", "user-fetch", "scraper"), default=None)

    p_rules = sub.add_parser("list-rules", help="List all audit rules (ACL001-ACL021)")
    p_rules.add_argument("--format", dest="output_format", choices=("text", "json"), default="text")

    sub.add_parser("mcp", help="Run the offline stdio MCP server")

    p_refresh = sub.add_parser("refresh-ranges", help="Download current official crawler IP ranges (requires network)")
    p_refresh.add_argument("--output", "-o", required=True, help="Write refreshed ranges JSON to this file")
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

    if args.command == "refresh-ranges":
        data = fetch_official_ranges()
        errors = data.get("errors") or {}
        Path(args.output).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        bots = [k for k, v in data.items() if isinstance(v, list)]
        print(f"wrote {len(bots)} crawler range list(s) to {args.output}", file=sys.stderr)
        if errors:
            for bot, err in sorted(errors.items()):
                print(f"warning: {bot}: {err}", file=sys.stderr)
            return 1 if not bots else 0
        return 0

    if args.command == "analyze":
        ip_mode = "keep" if args.keep_ips else args.ip_mode
        try:
            bundled = None
            if args.bundled_ranges and not args.ip_ranges:
                bundled = load_bundled_ranges()
            report = analyze_files(
                args.paths,
                input_format=args.input_format,
                ip_mode=ip_mode,
                robots_path=args.robots,
                sitemap_path=args.sitemap,
                llms_txt_path=args.llms_txt,
                ip_ranges_path=args.ip_ranges,
                storm_rpm=args.storm_rpm,
                honeypot_paths=load_honeypot_paths(args.honeypot_paths),
                rdns_verifier=ReverseDnsVerifier() if args.verify_rdns else None,
                ip_ranges_data=bundled,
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

        if args.export_waf:
            exported = render_waf_export(
                args.export_waf,
                ips=list(getattr(report, "block_ips", [])),
                user_agents=list(getattr(report, "block_user_agents", [])),
                honeypot_paths=list(getattr(report, "honeypot_paths", [])),
            )
            if args.export_waf_output:
                Path(args.export_waf_output).write_text(exported, encoding="utf-8")
            elif args.output:
                sys.stdout.write(exported)
            else:
                Path("remmap-export-waf.txt").write_text(exported, encoding="utf-8")
                print("wrote WAF export to remmap-export-waf.txt", file=sys.stderr)

        failed = _should_fail([f.severity for f in report.findings], args.fail_on)
        if args.strict and any(f.rule_id == "ACL017" for f in report.findings) and args.fail_on not in ("none", "never"):
            failed = True
        return 1 if failed else 0

    parser.print_help()
    return 0
