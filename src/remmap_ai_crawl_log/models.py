"""Core data models for remmap-ai-crawl-log."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class BotProfile:
    """Metadata for a known AI crawler in the versioned registry."""

    name: str
    vendor: str
    category: str  # "training" | "search" | "user-fetch" | "scraper"
    patterns: tuple[str, ...]
    description: str
    docs_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vendor": self.vendor,
            "category": self.category,
            "patterns": list(self.patterns),
            "description": self.description,
            "docs_url": self.docs_url,
        }


@dataclass
class LogEntry:
    """Normalized single HTTP access log record."""

    timestamp: datetime | None
    client_ip: str  # sanitized (hashed/dropped) unless --keep-ips
    method: str
    path: str  # path without query string (normalized leading /)
    query: str  # query string without leading ?
    status: int
    bytes_sent: int
    user_agent: str
    referer: str = ""
    host: str = ""
    source_file: str = "<stdin>"
    line_number: int = 0
    log_format: str = "unknown"
    raw_ip: str = ""  # transient in-memory only for CIDR verification; never serialized unless keep-ips
    bot_score: int | None = None  # Cloudflare BotScore (1 = automated, 99 = human) when present
    client_asn: str = ""
    ja3: str = ""
    ja4: str = ""


@dataclass(frozen=True)
class Rule:
    """Static definition of an audit rule."""

    id: str
    title: str
    severity: str  # "error" | "warning" | "info"
    category: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass
class Finding:
    """Single audit finding emitted by the rules engine."""

    rule_id: str
    severity: str
    message: str
    target: str
    bot: str = ""
    category: str = ""
    count: int = 1
    line: int | None = None
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "bot": self.bot,
            "category": self.category,
            "target": self.target,
            "count": self.count,
            "message": self.message,
            "remediation": self.remediation,
        }
        if self.line is not None:
            data["line"] = self.line
        if self.evidence:
            data["evidence"] = self.evidence
        return data


@dataclass
class BotStats:
    """Aggregated per-bot traffic and audit statistics."""

    name: str
    vendor: str
    category: str
    requests: int = 0
    unique_paths: int = 0
    total_bytes: int = 0
    status_2xx: int = 0
    status_3xx: int = 0
    status_403: int = 0
    status_404: int = 0
    status_429: int = 0
    status_4xx_other: int = 0
    status_5xx: int = 0
    top_paths: list[dict[str, Any]] = field(default_factory=list)
    verified_ip_hits: int = 0
    spoofed_ip_hits: int = 0
    disallowed_hits: int = 0
    non_sitemap_hits: int = 0
    llms_txt_hits: int = 0
    query_param_hits: int = 0
    non_get_hits: int = 0
    peak_rpm: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vendor": self.vendor,
            "category": self.category,
            "requests": self.requests,
            "unique_paths": self.unique_paths,
            "total_bytes": self.total_bytes,
            "status_buckets": {
                "2xx": self.status_2xx,
                "3xx": self.status_3xx,
                "403": self.status_403,
                "404": self.status_404,
                "429": self.status_429,
                "4xx_other": self.status_4xx_other,
                "5xx": self.status_5xx,
            },
            "top_paths": self.top_paths,
            "verified_ip_hits": self.verified_ip_hits,
            "spoofed_ip_hits": self.spoofed_ip_hits,
            "disallowed_hits": self.disallowed_hits,
            "non_sitemap_hits": self.non_sitemap_hits,
            "llms_txt_hits": self.llms_txt_hits,
            "query_param_hits": self.query_param_hits,
            "non_get_hits": self.non_get_hits,
            "peak_rpm": self.peak_rpm,
        }


@dataclass
class AnalysisReport:
    """Complete result of analyzing one or more log sources."""

    files: list[dict[str, Any]]
    total_lines: int
    parsed_entries: int
    parse_errors: int
    ai_bot_requests: int
    non_bot_requests: int
    total_ai_bytes: int
    ip_mode: str
    registry_version: str
    bot_stats: list[BotStats]
    findings: list[Finding]
    baseline_suppressed: int = 0
    crosschecks: dict[str, Any] = field(default_factory=dict)

    @property
    def ai_bot_share_pct(self) -> float:
        if self.parsed_entries == 0:
            return 0.0
        return round((self.ai_bot_requests / self.parsed_entries) * 100.0, 2)

    def finding_counts(self) -> dict[str, int]:
        counts = {"total": len(self.findings), "error": 0, "warning": 0, "info": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "files_analyzed": len(self.files),
                "total_lines": self.total_lines,
                "parsed_entries": self.parsed_entries,
                "parse_errors": self.parse_errors,
                "ai_bot_requests": self.ai_bot_requests,
                "non_bot_requests": self.non_bot_requests,
                "ai_bot_share_pct": self.ai_bot_share_pct,
                "unique_ai_bots": len(self.bot_stats),
                "total_ai_bytes": self.total_ai_bytes,
                "ip_mode": self.ip_mode,
                "registry_version": self.registry_version,
                "findings": self.finding_counts(),
                "baseline_suppressed": self.baseline_suppressed,
            },
            "files": self.files,
            "crosschecks": self.crosschecks,
            "bots": [b.to_dict() for b in self.bot_stats],
            "findings": [f.to_dict() for f in self.findings],
        }
