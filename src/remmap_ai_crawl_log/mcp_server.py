"""Offline stdio MCP server (JSON-RPC 2.0, newline-delimited) for remmap-ai-crawl-log."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .parsers import SUPPORTED_FORMATS
from .registry import BOT_REGISTRY, REGISTRY_VERSION, IPRangeVerifier, match_bot
from .rules import RULES, analyze_files, analyze_text

TOOLS: list[dict[str, Any]] = [
    {
        "name": "analyze_crawl_log_text",
        "description": (
            "Analyze inline web server access log text (nginx/Apache CLF/Combined, Cloudflare Logpush JSON/NDJSON, "
            "AWS CloudFront TSV, AWS ALB, S3 server access, HAProxy, IIS, Envoy, Fastly JSON, or Akamai JSON) for AI crawler activity, spoofed User-Agents, and robots.txt/sitemap/llms.txt compliance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_text": {"type": "string", "description": "Raw log lines to analyze"},
                "input_format": {"type": "string", "enum": list(SUPPORTED_FORMATS), "default": "auto"},
                "ip_mode": {"type": "string", "enum": ["hash", "drop", "keep"], "default": "hash"},
                "robots_txt": {"type": "string", "description": "Optional robots.txt content for Disallow cross-check"},
                "sitemap_xml": {"type": "string", "description": "Optional sitemap.xml content for crawl-budget cross-check"},
                "llms_txt": {"type": "string", "description": "Optional llms.txt content for AI discovery cross-check"},
                "ip_ranges": {
                    "type": "object",
                    "description": "Optional mapping of bot names to official CIDR range lists for spoofed-UA detection",
                },
                "storm_rpm": {"type": "integer", "default": 60},
            },
            "required": ["log_text"],
        },
    },
    {
        "name": "analyze_crawl_log_file",
        "description": "Analyze a local log file (.log, .ndjson, .tsv, .gz) or directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local log file or directory"},
                "input_format": {"type": "string", "enum": list(SUPPORTED_FORMATS), "default": "auto"},
                "ip_mode": {"type": "string", "enum": ["hash", "drop", "keep"], "default": "hash"},
                "robots_path": {"type": "string", "description": "Optional local path to robots.txt"},
                "sitemap_path": {"type": "string", "description": "Optional local path to sitemap.xml or .xml.gz"},
                "llms_txt_path": {"type": "string", "description": "Optional local path to llms.txt"},
                "ip_ranges_path": {"type": "string", "description": "Optional local path to CIDR IP ranges JSON"},
                "storm_rpm": {"type": "integer", "default": 60},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_ai_bots",
        "description": "List all known AI crawlers in the versioned RemMap registry, optionally filtered by category.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["training", "search", "user-fetch", "scraper"],
                    "description": "Optional bot category filter",
                }
            },
        },
    },
    {
        "name": "match_user_agent",
        "description": "Identify whether a User-Agent string matches a known AI crawler and optionally verify a client IP against CIDR ranges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_agent": {"type": "string", "description": "HTTP User-Agent string"},
                "client_ip": {"type": "string", "description": "Optional client IP address to verify"},
                "ip_ranges": {"type": "object", "description": "Optional bot-name to CIDR-list mapping"},
            },
            "required": ["user_agent"],
        },
    },
    {
        "name": "list_audit_rules",
        "description": "List all AI crawler log audit rules (ACL001-ACL021).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "analyze_crawl_log_text":
        report = analyze_text(
            str(args["log_text"]),
            input_format=str(args.get("input_format", "auto")),
            ip_mode=str(args.get("ip_mode", "hash")),
            robots_text=args.get("robots_txt"),
            sitemap_text=args.get("sitemap_xml"),
            llms_txt_text=args.get("llms_txt"),
            ip_ranges_data=args.get("ip_ranges"),
            storm_rpm=int(args.get("storm_rpm", 60)),
        )
        return report.to_dict()

    if name == "analyze_crawl_log_file":
        report = analyze_files(
            [str(args["path"])],
            input_format=str(args.get("input_format", "auto")),
            ip_mode=str(args.get("ip_mode", "hash")),
            robots_path=args.get("robots_path"),
            sitemap_path=args.get("sitemap_path"),
            llms_txt_path=args.get("llms_txt_path"),
            ip_ranges_path=args.get("ip_ranges_path"),
            storm_rpm=int(args.get("storm_rpm", 60)),
        )
        return report.to_dict()

    if name == "list_ai_bots":
        cat = args.get("category")
        bots = [b.to_dict() for b in BOT_REGISTRY if not cat or b.category == cat]
        return {"registry_version": REGISTRY_VERSION, "count": len(bots), "bots": bots}

    if name == "match_user_agent":
        ua = str(args["user_agent"])
        profile = match_bot(ua)
        result: dict[str, Any] = {
            "matched": profile is not None,
            "bot": profile.to_dict() if profile else None,
        }
        if profile is not None and args.get("client_ip") and isinstance(args.get("ip_ranges"), dict):
            verifier = IPRangeVerifier.from_dict(args["ip_ranges"])
            result["ip_verified"] = verifier.verify(profile.name, str(args["client_ip"]))
        return result

    if name == "list_audit_rules":
        return {"count": len(RULES), "rules": [RULES[k].to_dict() for k in sorted(RULES)]}

    raise ValueError(f"Unknown tool: {name}")


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-ai-crawl-log", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            payload = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_stdio_server(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0


def main() -> int:
    return run_stdio_server()
