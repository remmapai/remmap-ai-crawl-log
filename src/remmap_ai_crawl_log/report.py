"""Report formatters: text, json, markdown, standalone html, csv, and SARIF 2.1.0."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from . import __version__
from .baseline import finding_fingerprint
from .models import AnalysisReport
from .rules import RULES

TOOL_NAME = "remmap-ai-crawl-log"
TOOL_URI = "https://github.com/remmapai/remmap-ai-crawl-log"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
OUTPUT_FORMATS = ("text", "json", "markdown", "html", "csv", "sarif")


def _human_bytes(num: int) -> str:
    n = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{num} B"


def format_text(report: AnalysisReport) -> str:
    c = report.finding_counts()
    lines = [
        f"{TOOL_NAME} {__version__} (registry {report.registry_version}, ip_mode={report.ip_mode})",
        (
            f"Summary: files={len(report.files)}, entries={report.parsed_entries}, "
            f"ai_requests={report.ai_bot_requests} ({report.ai_bot_share_pct}%), "
            f"unique_bots={len(report.bot_stats)}, ai_bytes={_human_bytes(report.total_ai_bytes)}, "
            f"findings={c['total']} (error={c['error']}, warning={c['warning']}, info={c['info']})"
        ),
    ]
    if report.baseline_suppressed:
        lines[-1] += f", baseline_suppressed={report.baseline_suppressed}"
    if report.parse_errors:
        lines.append(f"  parse_errors={report.parse_errors}")

    if report.bot_stats:
        lines.append("")
        lines.append("AI Bots:")
        for b in report.bot_stats:
            lines.append(
                f"  {b.name:22s} [{b.category:10s}] reqs={b.requests:6d} paths={b.unique_paths:4d} "
                f"2xx={b.status_2xx} 3xx={b.status_3xx} 403={b.status_403} 404={b.status_404} "
                f"429={b.status_429} 5xx={b.status_5xx} bytes={_human_bytes(b.total_bytes)}"
            )
    else:
        lines.append("")
        lines.append("AI Bots: none detected.")

    lines.append("")
    lines.append("Findings:")
    if not report.findings:
        lines.append("  No findings.")
    else:
        for f in report.findings:
            loc = f"{f.target}:{f.line}" if f.line is not None else f.target
            lines.append(f"  {loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    return "\n".join(lines) + "\n"


def format_json(report: AnalysisReport) -> str:
    payload: dict[str, Any] = {
        "tool": TOOL_NAME,
        "version": __version__,
        **report.to_dict(),
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(report: AnalysisReport) -> str:
    c = report.finding_counts()
    lines = [
        f"# AI Crawler Log Analysis ({TOOL_NAME} v{__version__})",
        "",
        f"- **Files analyzed:** {len(report.files)}",
        f"- **Parsed entries:** {report.parsed_entries:,} (parse errors: {report.parse_errors:,})",
        f"- **AI bot requests:** {report.ai_bot_requests:,} ({report.ai_bot_share_pct}% of traffic)",
        f"- **Unique AI bots:** {len(report.bot_stats)}",
        f"- **AI bot bandwidth:** {_human_bytes(report.total_ai_bytes)}",
        f"- **IP privacy mode:** `{report.ip_mode}`",
        f"- **Findings:** {c['total']} (error: {c['error']}, warning: {c['warning']}, info: {c['info']})",
    ]
    if report.baseline_suppressed:
        lines.append(f"- **Baseline suppressed:** {report.baseline_suppressed}")

    lines.extend(["", "## Per-Bot Summary", ""])
    if not report.bot_stats:
        lines.append("_No known AI crawlers detected._")
    else:
        lines.append("| Bot | Vendor | Category | Requests | Unique Paths | 2xx | 3xx | 403 | 404 | 429 | 5xx | Bytes |")
        lines.append("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for b in report.bot_stats:
            lines.append(
                f"| {b.name} | {b.vendor} | {b.category} | {b.requests} | {b.unique_paths} | "
                f"{b.status_2xx} | {b.status_3xx} | {b.status_403} | {b.status_404} | "
                f"{b.status_429} | {b.status_5xx} | {_human_bytes(b.total_bytes)} |"
            )

    lines.extend(["", "## Findings", ""])
    if not report.findings:
        lines.append("_No audit findings._")
    else:
        lines.append("| Severity | Rule | Bot | Count | Message |")
        lines.append("| --- | --- | --- | ---: | --- |")
        for f in report.findings:
            msg = f.message.replace("|", "\\|")
            lines.append(f"| {f.severity.upper()} | `{f.rule_id}` | {f.bot or '-'} | {f.count} | {msg} |")

    return "\n".join(lines) + "\n"


def format_csv(report: AnalysisReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["rule_id", "severity", "bot", "category", "target", "count", "message", "remediation"])
    for f in report.findings:
        writer.writerow([f.rule_id, f.severity, f.bot, f.category, f.target, f.count, f.message, f.remediation])
    return buf.getvalue()


def format_sarif(report: AnalysisReport) -> str:
    used_ids = sorted({f.rule_id for f in report.findings})
    sarif_rules = []
    for rid in used_ids:
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
                "properties": {"category": rule.category, "tags": ["ai-crawler", rule.category]},
            }
        )

    results = []
    for f in report.findings:
        phys: dict[str, Any] = {
            "artifactLocation": {"uri": f.target.replace("\\", "/")},
        }
        if f.line is not None and f.line > 0:
            phys["region"] = {"startLine": f.line}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [{"physicalLocation": phys}],
                "partialFingerprints": {"primaryLocationLineHash": finding_fingerprint(f)},
                "properties": {"bot": f.bot, "count": f.count, "category": f.category},
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_html(report: AnalysisReport) -> str:
    """Render a standalone zero-dependency HTML5 report (no external CDNs or scripts)."""
    c = report.finding_counts()
    e = html.escape

    bot_rows = []
    for b in report.bot_stats:
        top_p = ", ".join(f"{e(item['path'])} ({item['requests']})" for item in b.top_paths[:3]) or "-"
        bot_rows.append(
            "<tr>"
            f"<td><strong>{e(b.name)}</strong><div class='sub'>{e(b.vendor)}</div></td>"
            f"<td><span class='pill cat-{e(b.category)}'>{e(b.category)}</span></td>"
            f"<td class='num'>{b.requests:,}</td>"
            f"<td class='num'>{b.unique_paths:,}</td>"
            f"<td class='num'>{b.status_2xx:,}</td>"
            f"<td class='num'>{b.status_3xx:,}</td>"
            f"<td class='num'>{b.status_403:,}</td>"
            f"<td class='num'>{b.status_404:,}</td>"
            f"<td class='num'>{b.status_429:,}</td>"
            f"<td class='num'>{b.status_5xx:,}</td>"
            f"<td class='num'>{e(_human_bytes(b.total_bytes))}</td>"
            f"<td class='paths'>{top_p}</td>"
            "</tr>"
        )
    bots_html = (
        "<table><thead><tr>"
        "<th>Bot</th><th>Category</th><th class='num'>Reqs</th><th class='num'>Paths</th>"
        "<th class='num'>2xx</th><th class='num'>3xx</th><th class='num'>403</th>"
        "<th class='num'>404</th><th class='num'>429</th><th class='num'>5xx</th>"
        "<th class='num'>Bytes</th><th>Top Paths</th>"
        "</tr></thead><tbody>"
        + "".join(bot_rows)
        + "</tbody></table>"
        if bot_rows
        else "<p class='empty'>No known AI crawlers detected in the analyzed logs.</p>"
    )

    finding_rows = []
    for f in report.findings:
        finding_rows.append(
            "<tr>"
            f"<td><span class='pill sev-{e(f.severity)}'>{e(f.severity.upper())}</span></td>"
            f"<td><code>{e(f.rule_id)}</code></td>"
            f"<td>{e(f.bot or '-')}</td>"
            f"<td class='num'>{f.count:,}</td>"
            f"<td>{e(f.message)}<div class='sub'>{e(f.remediation)}</div></td>"
            "</tr>"
        )
    findings_html = (
        "<table><thead><tr>"
        "<th>Severity</th><th>Rule</th><th>Bot</th><th class='num'>Count</th><th>Details &amp; Remediation</th>"
        "</tr></thead><tbody>"
        + "".join(finding_rows)
        + "</tbody></table>"
        if finding_rows
        else "<p class='empty'>No audit findings.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Crawler Log Report — {e(TOOL_NAME)} v{e(__version__)}</title>
<style>
  :root {{ --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; --accent: #38bdf8; }}
  @media (prefers-color-scheme: light) {{
    :root {{ --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569; --border: #e2e8f0; --accent: #0284c7; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 24px; }}
  h1 {{ margin: 0 0 4px; font-size: 1.6rem; }}
  h2 {{ margin: 28px 0 12px; font-size: 1.15rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .card .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .card .val {{ font-size: 1.45rem; font-weight: 700; margin-top: 4px; }}
  .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ font-size: 0.78rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .sub {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}
  .paths {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; max-width: 280px; word-break: break-word; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }}
  .sev-error {{ background: #ef444433; color: #f87171; border: 1px solid #ef444466; }}
  .sev-warning {{ background: #f59e0b33; color: #fbbf24; border: 1px solid #f59e0b66; }}
  .sev-info {{ background: #38bdf833; color: #38bdf8; border: 1px solid #38bdf866; }}
  .cat-training {{ background: #a855f733; color: #c084fc; }}
  .cat-search {{ background: #22c55e33; color: #4ade80; }}
  .cat-user-fetch {{ background: #38bdf833; color: #38bdf8; }}
  .cat-scraper {{ background: #f9731633; color: #fb923c; }}
  .empty {{ padding: 16px; color: var(--muted); margin: 0; }}
  footer {{ margin-top: 28px; color: var(--muted); font-size: 0.8rem; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>AI Crawler Log Analysis</h1>
  <div class="meta">Generated locally by {e(TOOL_NAME)} v{e(__version__)} &middot; Registry {e(report.registry_version)} &middot; IP mode: <code>{e(report.ip_mode)}</code></div>
  <div class="grid">
    <div class="card"><div class="label">Parsed Entries</div><div class="val">{report.parsed_entries:,}</div></div>
    <div class="card"><div class="label">AI Bot Requests</div><div class="val">{report.ai_bot_requests:,} ({report.ai_bot_share_pct}%)</div></div>
    <div class="card"><div class="label">Unique AI Bots</div><div class="val">{len(report.bot_stats)}</div></div>
    <div class="card"><div class="label">AI Bandwidth</div><div class="val">{e(_human_bytes(report.total_ai_bytes))}</div></div>
    <div class="card"><div class="label">Findings</div><div class="val">{c['total']} ({c['error']}E / {c['warning']}W / {c['info']}I)</div></div>
  </div>
  <h2>Per-Bot Breakdown</h2>
  <div class="panel">{bots_html}</div>
  <h2>Audit Findings</h2>
  <div class="panel">{findings_html}</div>
  <footer>Zero-upload offline report &middot; {e(TOOL_URI)}</footer>
</div>
</body>
</html>
"""


def render_report(report: AnalysisReport, output_format: str) -> str:
    if output_format == "text":
        return format_text(report)
    if output_format == "json":
        return format_json(report)
    if output_format == "markdown":
        return format_markdown(report)
    if output_format == "html":
        return format_html(report)
    if output_format == "csv":
        return format_csv(report)
    if output_format == "sarif":
        return format_sarif(report)
    raise ValueError(f"Unsupported output format: {output_format}")
