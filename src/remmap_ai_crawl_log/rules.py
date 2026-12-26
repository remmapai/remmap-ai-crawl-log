"""Audit rules (ACL001-ACL021) and streaming AI crawler analytics engine."""

from __future__ import annotations

import io
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .crosscheck import LlmsTxtPolicy, RobotsPolicy, SitemapIndex
from .models import AnalysisReport, BotProfile, BotStats, Finding, LogEntry, Rule
from .parsers import IPPrivacy, discover_log_files, iter_file, iter_stream
from .paths import normalize_path, traversal_reasons
from .registry import BOT_BY_NAME, REGISTRY_VERSION, IPRangeVerifier, match_bot

RULES: dict[str, Rule] = {
    "ACL001": Rule(
        id="ACL001",
        title="Spoofed AI Bot User-Agent",
        severity="error",
        category="authenticity",
        description="Requests claimed a known AI crawler User-Agent from IP addresses outside the verified CIDR ranges.",
        remediation="Block or challenge unverified User-Agents at the edge/WAF using official published CIDR ranges or reverse DNS verification.",
    ),
    "ACL002": Rule(
        id="ACL002",
        title="AI Bot Ignoring robots.txt Disallow",
        severity="error",
        category="compliance",
        description="An AI crawler requested paths disallowed for its User-Agent in robots.txt.",
        remediation="Enforce Disallow rules at the WAF, CDN, or reverse proxy layer for non-compliant crawlers rather than relying solely on robots.txt.",
    ),
    "ACL003": Rule(
        id="ACL003",
        title="Sensitive Path Probing by AI Crawler",
        severity="error",
        category="security",
        description="An AI crawler or spoofed bot requested sensitive administrative, configuration, or secret paths (such as /.env, /.git, /wp-admin).",
        remediation="Deny access to sensitive paths at the web server or CDN, verify crawler IP authenticity, and confirm no sensitive files are publicly exposed.",
    ),
    "ACL004": Rule(
        id="ACL004",
        title="High Rate of 403 Forbidden (Silent Block)",
        severity="warning",
        category="availability",
        description="An AI crawler received a high proportion of 403 Forbidden responses, which may silently block desired AI search or user-fetch traffic.",
        remediation="Review WAF, bot-management, and edge firewall rules to ensure desired search/user-fetch bots are allowed while unwanted training bots are intentionally blocked.",
    ),
    "ACL005": Rule(
        id="ACL005",
        title="Rate Limiting (429 Too Many Requests)",
        severity="warning",
        category="availability",
        description="An AI crawler triggered HTTP 429 rate-limit responses.",
        remediation="Tune rate-limit thresholds per bot category or publish explicit Crawl-delay/robots.txt policies so legitimate search bots are not starved.",
    ),
    "ACL006": Rule(
        id="ACL006",
        title="AI Crawl Storm / Rate Anomaly",
        severity="warning",
        category="performance",
        description="A single AI crawler exceeded the per-minute request burst threshold, risking origin load spikes.",
        remediation="Apply per-bot rate limits, edge caching, or CDN rules to cap aggressive AI crawler bursts.",
    ),
    "ACL007": Rule(
        id="ACL007",
        title="Heavy Crawling of Non-Sitemap Paths",
        severity="warning",
        category="crawl-budget",
        description="A large share of an AI crawler's successful requests targeted URLs absent from sitemap.xml, indicating crawl budget waste or orphan pages.",
        remediation="Add canonical public pages to sitemap.xml and block or noindex orphan, staging, or low-value URLs.",
    ),
    "ACL008": Rule(
        id="ACL008",
        title="AI Bots Never Fetched /llms.txt",
        severity="info",
        category="ai-discovery",
        description="An llms.txt file is configured, but zero AI crawlers requested /llms.txt in the analyzed logs.",
        remediation="Verify /llms.txt returns HTTP 200 with text/markdown or text/plain, is allowed in robots.txt, and is linked from documentation or site metadata.",
    ),
    "ACL009": Rule(
        id="ACL009",
        title="llms.txt Linked URLs Ignored by AI Crawlers",
        severity="info",
        category="ai-discovery",
        description="AI crawlers visited the site but fetched fewer than 25% of the curated URLs listed in llms.txt.",
        remediation="Check that llms.txt links resolve with HTTP 200 without redirects, are concise and high-signal, and are not blocked by robots.txt or WAF rules.",
    ),
    "ACL010": Rule(
        id="ACL010",
        title="High 404 Not Found Rate for AI Crawler",
        severity="warning",
        category="crawl-budget",
        description="An AI crawler encountered a high percentage of 404 Not Found responses.",
        remediation="Audit broken internal links, add 301 redirects for moved content, and clean stale URLs from sitemaps and llms.txt.",
    ),
    "ACL011": Rule(
        id="ACL011",
        title="Server Errors (5xx) Served to AI Crawler",
        severity="error",
        category="reliability",
        description="An AI crawler received HTTP 5xx server error responses from the origin.",
        remediation="Investigate origin error logs for the affected paths and add caching or graceful degradation for high-frequency crawler traffic.",
    ),
    "ACL012": Rule(
        id="ACL012",
        title="Training Bot Traffic Without Explicit robots.txt Policy",
        severity="warning",
        category="governance",
        description="A training-category AI crawler received 2xx responses while robots.txt has no explicit User-agent directive for it.",
        remediation="Add an explicit User-agent block in robots.txt (Allow or Disallow) for each major AI training crawler to document your content policy.",
    ),
    "ACL013": Rule(
        id="ACL013",
        title="Excessive 3xx Redirects for AI Crawler",
        severity="info",
        category="crawl-budget",
        description="A high proportion of an AI crawler's requests received 3xx redirects, wasting crawl budget.",
        remediation="Update canonical links, sitemaps, and llms.txt to point directly to final destination URLs without redirect chains.",
    ),
    "ACL014": Rule(
        id="ACL014",
        title="High Bandwidth Consumption by Training/Scraper Bots",
        severity="warning",
        category="cost",
        description="Training or scraper AI crawlers consumed the majority of AI crawler response bandwidth.",
        remediation="Serve compressed responses, cache static assets at the edge, or restrict high-bandwidth training crawlers via robots.txt and WAF rules.",
    ),
    "ACL015": Rule(
        id="ACL015",
        title="Query-String / Faceted URL Crawl Trap",
        severity="info",
        category="crawl-budget",
        description="A large share of an AI crawler's requests contained query parameters, suggesting a faceted-search or tracking-parameter crawl trap.",
        remediation="Disallow high-cardinality query parameters in robots.txt and emit canonical link headers for parameterized URLs.",
    ),
    "ACL016": Rule(
        id="ACL016",
        title="Non-GET/HEAD HTTP Methods Used by AI Crawler",
        severity="info",
        category="security",
        description="An AI crawler sent non-read HTTP methods (such as POST, PUT, DELETE, or PATCH) to origin endpoints.",
        remediation="Verify whether the traffic is spoofed and block unexpected HTTP methods for crawler User-Agents at the edge.",
    ),
    "ACL017": Rule(
        id="ACL017",
        title="Unrecognized or Unparsed Log Format",
        severity="warning",
        category="coverage",
        description="A non-empty log source produced zero parsed entries, or more than half of its lines failed to parse, so results may be incomplete rather than clean.",
        remediation="Check the log format and pass --input-format explicitly (nginx, apache, cloudflare, cloudfront, alb, s3, haproxy, iis, envoy, fastly, akamai). Use --strict to fail CI when logs cannot be parsed.",
    ),
    "ACL018": Rule(
        id="ACL018",
        title="Path Traversal or Encoded Path Probing",
        severity="error",
        category="security",
        description="A request used dot-dot segments, percent-encoded or double-encoded path characters, backslash separators, or NUL bytes to probe or evade path filters.",
        remediation="Normalize and decode request paths at the edge before applying access rules, reject traversal sequences, and verify the targeted files are not exposed.",
    ),
    "ACL019": Rule(
        id="ACL019",
        title="Disguised or Residential-Proxy Scraper Behavior",
        severity="warning",
        category="security",
        description="A client presenting a normal browser User-Agent showed automated scraping signals such as a low Cloudflare BotScore, burst cadence, systematic crawling without static-asset fetches, a high 403/404 ratio, or a JA3/JA4 fingerprint shared across many client IPs.",
        remediation="Review the client and fingerprint in CDN bot analytics, apply managed challenges or rate limits to the JA3/JA4 fingerprint or ASN, and confirm the traffic is not a legitimate browser user.",
    ),
    "ACL020": Rule(
        id="ACL020",
        title="Honeypot / Trap URL Accessed",
        severity="error",
        category="security",
        description="A client requested a configured honeypot or trap URL that legitimate users and compliant crawlers never request.",
        remediation="Block or challenge the client at the WAF or CDN, and export block rules with --export-waf.",
    ),
    "ACL021": Rule(
        id="ACL021",
        title="Reverse DNS Verification Failed for Declared Crawler",
        severity="error",
        category="authenticity",
        description="Forward-confirmed reverse DNS for a client claiming a known crawler User-Agent failed, or the confirmed hostname is outside the operator's official crawler domains.",
        remediation="Treat the requests as spoofed and block or challenge them; re-check with the operator's published IP ranges.",
    ),
}

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:"
    r"\.env(?:\.|$)|"
    r"\.git(?:/|$)|"
    r"\.svn(?:/|$)|"
    r"\.aws(?:/|$)|"
    r"\.ssh(?:/|$)|"
    r"wp-admin(?:/|$)|"
    r"wp-login\.php$|"
    r"xmlrpc\.php$|"
    r"phpinfo\.php$|"
    r"phpmyadmin(?:/|$)|"
    r"server-status$|"
    r"actuator(?:/|$)|"
    r"config\.(?:php|yml|yaml|json|bak)$|"
    r"backup\.sql(?:\.gz)?$|"
    r"id_rsa$"
    r")"
)

_STATIC_ASSET_EXT_RE = re.compile(
    r"(?i)\.(?:css|js|mjs|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|eot|map)$"
)


class _ClientAccumulator:
    """Per-client behavior for non-declared-bot traffic and honeypot hits."""

    def __init__(self, entry: LogEntry) -> None:
        self.raw_ip = entry.raw_ip
        self.display_ip = entry.client_ip or "<dropped>"
        self.user_agent = entry.user_agent
        self.label = ""
        self.requests = 0
        self.paths: Counter[str] = Counter()
        self.static_hits = 0
        self.status_403 = 0
        self.status_404 = 0
        self.bot_scores: list[int] = []
        self.asns: Counter[str] = Counter()
        self.ja3: set[str] = set()
        self.ja4: set[str] = set()
        self.minute_buckets: Counter[str] = Counter()
        self.first_target = entry.source_file
        self.first_line: int | None = entry.line_number or None

    def add(self, entry: LogEntry, norm_path: str) -> None:
        self.requests += 1
        self.paths[norm_path] += 1
        if _STATIC_ASSET_EXT_RE.search(norm_path):
            self.static_hits += 1
        if entry.status == 403:
            self.status_403 += 1
        elif entry.status == 404:
            self.status_404 += 1
        if entry.bot_score is not None:
            self.bot_scores.append(entry.bot_score)
        if entry.client_asn:
            self.asns[entry.client_asn] += 1
        if entry.ja3:
            self.ja3.add(entry.ja3)
        if entry.ja4:
            self.ja4.add(entry.ja4)
        if entry.timestamp is not None:
            self.minute_buckets[entry.timestamp.strftime("%Y-%m-%dT%H:%M")] += 1


_BROWSER_UA_RE = re.compile(r"(?i)^mozilla/\d")


def _looks_like_browser(ua: str) -> bool:
    return bool(ua) and bool(_BROWSER_UA_RE.search(ua.strip()))


def _prepare_honeypots(paths: list[str]) -> list[str]:
    traps: list[str] = []
    for raw in paths:
        p = (raw or "").strip()
        if not p or p.startswith("#"):
            continue
        norm = normalize_path(p)
        if norm not in traps:
            traps.append(norm)
    return traps


def _hits_honeypot(norm_path: str, traps: list[str]) -> bool:
    candidate = norm_path.rstrip("/") or "/"
    for trap in traps:
        t = trap.rstrip("/") or "/"
        if candidate == t:
            return True
        if t != "/" and candidate.startswith(t + "/"):
            return True
    return False


def load_honeypot_paths(values: list[str] | None) -> list[str]:
    """Expand --honeypot-paths values: comma-separated paths and/or files of paths."""
    out: list[str] = []
    for value in values or []:
        candidate = Path(value)
        if value and candidate.is_file():
            for line in candidate.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line)
            continue
        for part in value.split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


class _BotAccumulator:
    def __init__(self, profile: BotProfile) -> None:
        self.profile = profile
        self.requests = 0
        self.total_bytes = 0
        self.status_2xx = 0
        self.status_3xx = 0
        self.status_403 = 0
        self.status_404 = 0
        self.status_429 = 0
        self.status_4xx_other = 0
        self.status_5xx = 0
        self.paths: Counter[str] = Counter()
        self.verified_ip_hits = 0
        self.spoofed_ip_hits = 0
        self.spoofed_samples: list[str] = []
        self.disallowed_hits = 0
        self.disallowed_paths: Counter[str] = Counter()
        self.sensitive_hits = 0
        self.sensitive_paths: Counter[str] = Counter()
        self.content_2xx_3xx_hits = 0
        self.non_sitemap_hits = 0
        self.non_sitemap_paths: Counter[str] = Counter()
        self.llms_txt_hits = 0
        self.query_param_hits = 0
        self.non_get_hits = 0
        self.non_get_methods: Counter[str] = Counter()
        self.minute_buckets: Counter[str] = Counter()
        self.first_target = ""
        self.first_line: int | None = None
        self.traversal_hits = 0
        self.traversal_paths: Counter[str] = Counter()
        self.spoofed_raw_ips: set[str] = set()
        self.rdns_failures = 0
        self.rdns_samples: list[str] = []

    def to_stats(self) -> BotStats:
        peak_rpm = max(self.minute_buckets.values()) if self.minute_buckets else 0
        top = [{"path": p, "requests": c} for p, c in self.paths.most_common(10)]
        return BotStats(
            name=self.profile.name,
            vendor=self.profile.vendor,
            category=self.profile.category,
            requests=self.requests,
            unique_paths=len(self.paths),
            total_bytes=self.total_bytes,
            status_2xx=self.status_2xx,
            status_3xx=self.status_3xx,
            status_403=self.status_403,
            status_404=self.status_404,
            status_429=self.status_429,
            status_4xx_other=self.status_4xx_other,
            status_5xx=self.status_5xx,
            top_paths=top,
            verified_ip_hits=self.verified_ip_hits,
            spoofed_ip_hits=self.spoofed_ip_hits,
            disallowed_hits=self.disallowed_hits,
            non_sitemap_hits=self.non_sitemap_hits,
            llms_txt_hits=self.llms_txt_hits,
            query_param_hits=self.query_param_hits,
            non_get_hits=self.non_get_hits,
            peak_rpm=peak_rpm,
        )


def _make_finding(
    rule_id: str,
    message: str,
    *,
    target: str,
    bot: str = "",
    count: int = 1,
    line: int | None = None,
    evidence: dict[str, Any] | None = None,
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        message=message,
        target=target,
        bot=bot,
        category=rule.category,
        count=count,
        line=line,
        remediation=rule.remediation,
        evidence=evidence or {},
    )


def analyze_entries(
    entries: Iterable[LogEntry],
    *,
    files_meta: list[dict[str, Any]],
    ip_mode: str = "hash",
    robots: RobotsPolicy | None = None,
    sitemap: SitemapIndex | None = None,
    llms_txt: LlmsTxtPolicy | None = None,
    ip_verifier: IPRangeVerifier | None = None,
    storm_rpm: int = 60,
    honeypot_paths: list[str] | None = None,
    rdns_verifier: Any | None = None,
) -> AnalysisReport:
    """Aggregate streaming LogEntry records and evaluate ACL001-ACL021 audit rules."""
    accumulators: dict[str, _BotAccumulator] = {}
    ai_requests = 0
    non_bot_requests = 0
    total_ai_bytes = 0
    total_llms_txt_hits = 0
    llms_linked_fetched: set[str] = set()
    first_source = files_meta[0]["path"] if files_meta else "<stdin>"
    traps = _prepare_honeypots(honeypot_paths or [])
    honeypot_hits: dict[str, _ClientAccumulator] = {}
    honeypot_total = 0
    clients: dict[str, _ClientAccumulator] = {}

    for entry in entries:
        norm_path = normalize_path(entry.path)
        profile = match_bot(entry.user_agent)

        if traps and _hits_honeypot(norm_path, traps):
            honeypot_total += 1
            key = entry.raw_ip or entry.client_ip or "<unknown>"
            hc = honeypot_hits.get(key)
            if hc is None:
                hc = _ClientAccumulator(entry)
                honeypot_hits[key] = hc
            hc.add(entry, norm_path)
            hc.label = profile.name if profile is not None else ""

        if profile is None:
            non_bot_requests += 1
            if _looks_like_browser(entry.user_agent):
                key = entry.raw_ip or entry.client_ip or ""
                if key:
                    cc = clients.get(key)
                    if cc is None:
                        cc = _ClientAccumulator(entry)
                        clients[key] = cc
                    cc.add(entry, norm_path)
            continue

        ai_requests += 1
        total_ai_bytes += entry.bytes_sent
        acc = accumulators.get(profile.name)
        if acc is None:
            acc = _BotAccumulator(profile)
            acc.first_target = entry.source_file
            acc.first_line = entry.line_number or None
            accumulators[profile.name] = acc

        acc.requests += 1
        acc.total_bytes += entry.bytes_sent
        acc.paths[entry.path] += 1

        st = entry.status
        if 200 <= st < 300:
            acc.status_2xx += 1
        elif 300 <= st < 400:
            acc.status_3xx += 1
        elif st == 403:
            acc.status_403 += 1
        elif st == 404:
            acc.status_404 += 1
        elif st == 429:
            acc.status_429 += 1
        elif 400 <= st < 500:
            acc.status_4xx_other += 1
        elif 500 <= st < 600:
            acc.status_5xx += 1

        if entry.query:
            acc.query_param_hits += 1

        if entry.method not in ("GET", "HEAD"):
            acc.non_get_hits += 1
            acc.non_get_methods[entry.method] += 1

        if entry.timestamp is not None:
            bucket = entry.timestamp.strftime("%Y-%m-%dT%H:%M")
            acc.minute_buckets[bucket] += 1

        if _SENSITIVE_PATH_RE.search(norm_path) or _SENSITIVE_PATH_RE.search(entry.path):
            acc.sensitive_hits += 1
            acc.sensitive_paths[entry.path] += 1

        reasons = traversal_reasons(entry.path)
        if reasons:
            acc.traversal_hits += 1
            acc.traversal_paths[entry.path] += 1

        # Offline CIDR verification uses transient raw_ip before discarding
        if ip_verifier is not None:
            verified = ip_verifier.verify(profile.name, entry.raw_ip)
            if verified is True:
                acc.verified_ip_hits += 1
            elif verified is False:
                acc.spoofed_ip_hits += 1
                if entry.raw_ip:
                    acc.spoofed_raw_ips.add(entry.raw_ip)
                if len(acc.spoofed_samples) < 5:
                    # Only include sanitized client_ip (or "<dropped>") — never raw IP unless keep-ips
                    sample_ip = entry.client_ip or "<dropped>"
                    if sample_ip not in acc.spoofed_samples:
                        acc.spoofed_samples.append(sample_ip)

        # robots.txt cross-check
        if robots is not None and norm_path != "/robots.txt":
            if not robots.is_allowed(profile.name, norm_path):
                acc.disallowed_hits += 1
                acc.disallowed_paths[entry.path] += 1

        if rdns_verifier is not None and entry.raw_ip:
            _host, ok = rdns_verifier.check(profile.name, entry.raw_ip)
            if ok is False:
                acc.rdns_failures += 1
                sample = entry.client_ip or "<dropped>"
                if sample not in acc.rdns_samples and len(acc.rdns_samples) < 5:
                    acc.rdns_samples.append(sample)
                if entry.raw_ip:
                    acc.spoofed_raw_ips.add(entry.raw_ip)

        # sitemap.xml cross-check (only content URLs returning 2xx/3xx, excluding static assets & robots/llms)
        if sitemap is not None and 200 <= st < 400:
            if (
                entry.path not in ("/robots.txt", "/llms.txt", "/sitemap.xml")
                and not _STATIC_ASSET_EXT_RE.search(entry.path)
            ):
                acc.content_2xx_3xx_hits += 1
                if not sitemap.contains(entry.path):
                    acc.non_sitemap_hits += 1
                    acc.non_sitemap_paths[entry.path] += 1

        # llms.txt cross-check
        if entry.path.rstrip("/") == "/llms.txt":
            acc.llms_txt_hits += 1
            total_llms_txt_hits += 1
        if llms_txt is not None and llms_txt.matches_linked_path(entry.path):
            norm = entry.path.rstrip("/") if len(entry.path) > 1 else entry.path
            llms_linked_fetched.add(norm)

    # Sort bots by request count descending, then name
    sorted_accs = sorted(accumulators.values(), key=lambda a: (-a.requests, a.profile.name))
    bot_stats = [a.to_stats() for a in sorted_accs]

    findings: list[Finding] = []
    training_scraper_bytes = 0
    training_scraper_reqs = 0

    for acc in sorted_accs:
        name = acc.profile.name
        target = acc.first_target or first_source
        reqs = acc.requests

        if acc.profile.category in ("training", "scraper"):
            training_scraper_bytes += acc.total_bytes
            training_scraper_reqs += reqs

        # ACL001: Spoofed AI Bot User-Agent
        if acc.spoofed_ip_hits > 0:
            findings.append(
                _make_finding(
                    "ACL001",
                    f"{name} had {acc.spoofed_ip_hits}/{reqs} request(s) from IPs outside verified CIDR ranges.",
                    target=target,
                    bot=name,
                    count=acc.spoofed_ip_hits,
                    line=acc.first_line,
                    evidence={"spoofed_hits": acc.spoofed_ip_hits, "client_samples": acc.spoofed_samples},
                )
            )

        # ACL002: AI Bot Ignoring robots.txt Disallow
        if acc.disallowed_hits > 0:
            top_disallowed = [p for p, _ in acc.disallowed_paths.most_common(5)]
            findings.append(
                _make_finding(
                    "ACL002",
                    f"{name} made {acc.disallowed_hits} request(s) to paths disallowed by robots.txt (e.g., {', '.join(top_disallowed[:3])}).",
                    target=target,
                    bot=name,
                    count=acc.disallowed_hits,
                    line=acc.first_line,
                    evidence={"disallowed_hits": acc.disallowed_hits, "sample_paths": top_disallowed},
                )
            )

        # ACL003: Sensitive Path Probing
        if acc.sensitive_hits > 0:
            top_sens = [p for p, _ in acc.sensitive_paths.most_common(5)]
            findings.append(
                _make_finding(
                    "ACL003",
                    f"{name} probed {acc.sensitive_hits} sensitive path(s): {', '.join(top_sens[:3])}.",
                    target=target,
                    bot=name,
                    count=acc.sensitive_hits,
                    line=acc.first_line,
                    evidence={"sensitive_hits": acc.sensitive_hits, "sample_paths": top_sens},
                )
            )

        # ACL004: High Rate of 403 Forbidden (Silent Block)
        if reqs >= 5 and (acc.status_403 / reqs) >= 0.30:
            pct = round((acc.status_403 / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL004",
                    f"{name} received 403 Forbidden on {acc.status_403}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.status_403,
                    line=acc.first_line,
                    evidence={"status_403": acc.status_403, "requests": reqs, "pct": pct},
                )
            )

        # ACL005: Rate Limiting (429)
        if acc.status_429 >= 5 or (reqs >= 10 and (acc.status_429 / reqs) >= 0.10):
            pct = round((acc.status_429 / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL005",
                    f"{name} hit HTTP 429 rate limits on {acc.status_429}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.status_429,
                    line=acc.first_line,
                    evidence={"status_429": acc.status_429, "requests": reqs, "pct": pct},
                )
            )

        # ACL006: AI Crawl Storm / Rate Anomaly
        peak_rpm = max(acc.minute_buckets.values()) if acc.minute_buckets else 0
        if peak_rpm >= storm_rpm:
            peak_min = max(acc.minute_buckets.items(), key=lambda kv: kv[1])[0]
            findings.append(
                _make_finding(
                    "ACL006",
                    f"{name} peaked at {peak_rpm} requests/min during {peak_min} UTC (threshold: {storm_rpm}/min).",
                    target=target,
                    bot=name,
                    count=peak_rpm,
                    line=acc.first_line,
                    evidence={"peak_rpm": peak_rpm, "peak_minute_utc": peak_min, "threshold": storm_rpm},
                )
            )

        # ACL007: Heavy Crawling of Non-Sitemap Paths
        if (
            sitemap is not None
            and acc.content_2xx_3xx_hits >= 5
            and (acc.non_sitemap_hits / acc.content_2xx_3xx_hits) >= 0.40
        ):
            pct = round((acc.non_sitemap_hits / acc.content_2xx_3xx_hits) * 100.0, 1)
            sample = [p for p, _ in acc.non_sitemap_paths.most_common(5)]
            findings.append(
                _make_finding(
                    "ACL007",
                    f"{name} spent {acc.non_sitemap_hits}/{acc.content_2xx_3xx_hits} ({pct}%) content fetches on paths absent from sitemap.xml.",
                    target=target,
                    bot=name,
                    count=acc.non_sitemap_hits,
                    line=acc.first_line,
                    evidence={"non_sitemap_hits": acc.non_sitemap_hits, "pct": pct, "sample_paths": sample},
                )
            )

        # ACL010: High 404 Not Found Rate
        if reqs >= 5 and (acc.status_404 / reqs) >= 0.25:
            pct = round((acc.status_404 / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL010",
                    f"{name} hit 404 Not Found on {acc.status_404}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.status_404,
                    line=acc.first_line,
                    evidence={"status_404": acc.status_404, "requests": reqs, "pct": pct},
                )
            )

        # ACL011: Server Errors (5xx)
        if acc.status_5xx >= 3 or (reqs >= 10 and (acc.status_5xx / reqs) >= 0.05):
            pct = round((acc.status_5xx / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL011",
                    f"{name} received HTTP 5xx server errors on {acc.status_5xx}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.status_5xx,
                    line=acc.first_line,
                    evidence={"status_5xx": acc.status_5xx, "requests": reqs, "pct": pct},
                )
            )

        # ACL012: Training Bot Without Explicit robots.txt Policy
        if (
            robots is not None
            and acc.profile.category == "training"
            and acc.status_2xx > 0
            and not robots.has_explicit_agent(name)
        ):
            findings.append(
                _make_finding(
                    "ACL012",
                    f"Training crawler {name} received {acc.status_2xx} HTTP 2xx responses without an explicit User-agent directive in robots.txt.",
                    target=target,
                    bot=name,
                    count=acc.status_2xx,
                    line=acc.first_line,
                    evidence={"status_2xx": acc.status_2xx},
                )
            )

        # ACL013: Excessive 3xx Redirects
        if reqs >= 5 and (acc.status_3xx / reqs) >= 0.30:
            pct = round((acc.status_3xx / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL013",
                    f"{name} received 3xx redirects on {acc.status_3xx}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.status_3xx,
                    line=acc.first_line,
                    evidence={"status_3xx": acc.status_3xx, "requests": reqs, "pct": pct},
                )
            )

        # ACL015: Query-String / Faceted URL Crawl Trap
        if reqs >= 5 and (acc.query_param_hits / reqs) >= 0.35:
            pct = round((acc.query_param_hits / reqs) * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL015",
                    f"{name} sent query-string parameters on {acc.query_param_hits}/{reqs} requests ({pct}%).",
                    target=target,
                    bot=name,
                    count=acc.query_param_hits,
                    line=acc.first_line,
                    evidence={"query_param_hits": acc.query_param_hits, "requests": reqs, "pct": pct},
                )
            )

        # ACL016: Non-GET/HEAD HTTP Methods
        if acc.non_get_hits > 0:
            methods = dict(acc.non_get_methods.most_common(5))
            findings.append(
                _make_finding(
                    "ACL016",
                    f"{name} used non-GET/HEAD HTTP methods on {acc.non_get_hits} request(s): {', '.join(f'{k}={v}' for k, v in methods.items())}.",
                    target=target,
                    bot=name,
                    count=acc.non_get_hits,
                    line=acc.first_line,
                    evidence={"methods": methods},
                )
            )

    # ACL018: Path Traversal or Encoded Path Probing
    for acc in sorted_accs:
        if acc.traversal_hits > 0:
            samples = [pth for pth, _ in acc.traversal_paths.most_common(5)]
            findings.append(
                _make_finding(
                    "ACL018",
                    f"{acc.profile.name} sent {acc.traversal_hits} request(s) with traversal or encoded-path evasion (e.g., {', '.join(samples[:3])}).",
                    target=acc.first_target or first_source,
                    bot=acc.profile.name,
                    count=acc.traversal_hits,
                    line=acc.first_line,
                    evidence={"traversal_hits": acc.traversal_hits, "sample_paths": samples},
                )
            )
        if acc.rdns_failures > 0:
            findings.append(
                _make_finding(
                    "ACL021",
                    f"{acc.profile.name} had {acc.rdns_failures} request(s) that failed forward-confirmed reverse DNS for the operator's official crawler domains.",
                    target=acc.first_target or first_source,
                    bot=acc.profile.name,
                    count=acc.rdns_failures,
                    line=acc.first_line,
                    evidence={"rdns_failures": acc.rdns_failures, "client_samples": acc.rdns_samples},
                )
            )

    # ACL020: Honeypot / trap URL accessed
    block_ips: set[str] = set()
    block_uas: set[str] = set()
    for acc in sorted_accs:
        block_ips.update(acc.spoofed_raw_ips)
        if acc.spoofed_ip_hits > 0 or acc.rdns_failures > 0:
            block_uas.add(acc.profile.name)
    for key, hc in sorted(honeypot_hits.items(), key=lambda kv: (-kv[1].requests, kv[0])):
        samples = [pth for pth, _ in hc.paths.most_common(5)]
        who = hc.label or "A client"
        findings.append(
            _make_finding(
                "ACL020",
                f"{who} ({hc.display_ip}) requested honeypot/trap URL(s) {hc.requests} time(s): {', '.join(samples[:3])}.",
                target=hc.first_target or first_source,
                bot=hc.label,
                count=hc.requests,
                line=hc.first_line,
                evidence={"client": hc.display_ip, "hits": hc.requests, "sample_paths": samples, "user_agent": hc.user_agent},
            )
        )
        if hc.raw_ip:
            block_ips.add(hc.raw_ip)
        if hc.label:
            block_uas.add(hc.label)

    # ACL019: Disguised / residential-proxy scraper behavior
    ja4_ips: dict[str, set[str]] = defaultdict(set)
    for key, cc in clients.items():
        for fp in cc.ja4:
            ja4_ips[fp].add(key)
    for key, cc in sorted(clients.items(), key=lambda kv: (-kv[1].requests, kv[0])):
        reqs = cc.requests
        if reqs < 8:
            continue
        signals: list[str] = []
        low_score = bool(cc.bot_scores) and (sorted(cc.bot_scores)[len(cc.bot_scores) // 2] <= 30)
        if low_score:
            signals.append("low Cloudflare BotScore")
        peak = max(cc.minute_buckets.values()) if cc.minute_buckets else 0
        burst = peak >= 20
        if burst:
            signals.append(f"burst cadence ({peak}/min)")
        unique_ratio = len(cc.paths) / reqs
        systematic = cc.static_hits == 0 and unique_ratio >= 0.8
        if systematic:
            signals.append("systematic crawl with no static-asset fetches")
        err_ratio = (cc.status_403 + cc.status_404) / reqs
        high_err = err_ratio >= 0.30
        if high_err:
            signals.append(f"high 403/404 ratio ({round(err_ratio * 100)}%)")
        shared = max((len(ja4_ips[fp]) for fp in cc.ja4), default=0)
        residential = shared >= 3
        if residential:
            signals.append(f"JA4 fingerprint shared across {shared} client IPs")
        strong = low_score or residential
        behavioral = systematic and (burst or high_err)
        if len(signals) >= 2 and (strong or behavioral or (burst and high_err)):
            findings.append(
                _make_finding(
                    "ACL019",
                    f"Browser-UA client {cc.display_ip} made {reqs} requests with disguised-scraper signals: {', '.join(signals)}.",
                    target=cc.first_target or first_source,
                    count=reqs,
                    line=cc.first_line,
                    evidence={
                        "client": cc.display_ip,
                        "requests": reqs,
                        "signals": signals,
                        "user_agent": cc.user_agent,
                        "asn": [a for a, _ in cc.asns.most_common(3)],
                        "ja3": sorted(cc.ja3)[:3],
                        "ja4": sorted(cc.ja4)[:3],
                        "bot_score_median": sorted(cc.bot_scores)[len(cc.bot_scores) // 2] if cc.bot_scores else None,
                    },
                )
            )
            if cc.raw_ip:
                block_ips.add(cc.raw_ip)

    # ACL019 (residential proxy): one JA4 fingerprint spread over many browser-UA client IPs.
    flagged_clients = set(block_ips)
    for fp, ip_keys in sorted(ja4_ips.items()):
        if len(ip_keys) < 3:
            continue
        members = [clients[k] for k in ip_keys]
        total = sum(m.requests for m in members)
        static = sum(m.static_hits for m in members)
        if total < 12 or static > 0:
            continue
        if all((m.raw_ip or "") in flagged_clients for m in members):
            continue
        scores = sorted(sc for m in members for sc in m.bot_scores)
        median = scores[len(scores) // 2] if scores else None
        low = median is not None and median <= 30
        if not low and total < 20:
            continue
        first = members[0]
        signals = [f"JA4 fingerprint shared across {len(ip_keys)} client IPs", "no static-asset fetches"]
        if low:
            signals.append("low Cloudflare BotScore")
        findings.append(
            _make_finding(
                "ACL019",
                f"{len(ip_keys)} browser-UA client IPs sharing one JA4 fingerprint made {total} requests consistent with a residential-proxy scraper ({', '.join(signals)}).",
                target=first.first_target or first_source,
                count=total,
                line=first.first_line,
                evidence={
                    "ja4": fp,
                    "client_ips": sorted(m.display_ip for m in members)[:10],
                    "requests": total,
                    "signals": signals,
                    "bot_score_median": median,
                },
            )
        )
        for m in members:
            if m.raw_ip:
                block_ips.add(m.raw_ip)

    # ACL017: Unrecognized or unparsed log format
    unparsed_files: list[str] = []
    for meta in files_meta:
        total = int(meta.get("total_lines", 0) or 0)
        parsed_n = int(meta.get("parsed_entries", 0) or 0)
        errs = int(meta.get("parse_errors", 0) or 0)
        if total <= 0:
            continue
        if parsed_n == 0 or (errs / total) > 0.5:
            unparsed_files.append(str(meta.get("path", "<stdin>")))
            findings.append(
                _make_finding(
                    "ACL017",
                    f"{meta.get('path', '<stdin>')} has {parsed_n} parsed entr{'y' if parsed_n == 1 else 'ies'} and {errs} unparsed line(s) out of {total}; the log format may be unrecognized (detected: {meta.get('format', 'unknown')}).",
                    target=str(meta.get("path", "<stdin>")),
                    count=errs or total,
                    evidence={
                        "total_lines": total,
                        "parsed_entries": parsed_n,
                        "parse_errors": errs,
                        "detected_format": meta.get("format", "unknown"),
                    },
                )
            )

    # Site-wide llms.txt checks (ACL008, ACL009)
    crosschecks: dict[str, Any] = {
        "robots_enabled": robots is not None,
        "sitemap_enabled": sitemap is not None,
        "sitemap_urls": len(sitemap.paths) if sitemap is not None else 0,
        "llms_txt_enabled": llms_txt is not None,
        "ip_ranges_enabled": ip_verifier is not None,
        "ip_ranges_bots": ip_verifier.configured_bots if ip_verifier is not None else [],
    }
    if llms_txt is not None:
        total_linked = len(llms_txt.linked_paths)
        fetched_linked = len(llms_linked_fetched)
        coverage_pct = round((fetched_linked / total_linked) * 100.0, 1) if total_linked > 0 else 0.0
        crosschecks["llms_txt_hits"] = total_llms_txt_hits
        crosschecks["llms_txt_linked_total"] = total_linked
        crosschecks["llms_txt_linked_fetched"] = fetched_linked
        crosschecks["llms_txt_coverage_pct"] = coverage_pct
        if ai_requests > 0 and total_llms_txt_hits == 0:
            findings.append(
                _make_finding(
                    "ACL008",
                    f"Zero AI crawlers fetched /llms.txt across {ai_requests} AI bot requests.",
                    target=first_source,
                    count=ai_requests,
                    evidence={"ai_requests": ai_requests},
                )
            )
        if ai_requests > 0 and total_linked >= 2 and (fetched_linked / total_linked) < 0.25:
            findings.append(
                _make_finding(
                    "ACL009",
                    f"AI crawlers fetched only {fetched_linked}/{total_linked} ({coverage_pct}%) curated URLs listed in llms.txt.",
                    target=first_source,
                    count=total_linked - fetched_linked,
                    evidence={
                        "linked_total": total_linked,
                        "linked_fetched": fetched_linked,
                        "coverage_pct": coverage_pct,
                    },
                )
            )

    # ACL014: High Bandwidth Consumption by Training/Scraper Bots
    if total_ai_bytes > 0 and training_scraper_reqs >= 10:
        share = training_scraper_bytes / total_ai_bytes
        if share >= 0.50:
            pct = round(share * 100.0, 1)
            findings.append(
                _make_finding(
                    "ACL014",
                    f"Training/scraper AI bots consumed {training_scraper_bytes:,} of {total_ai_bytes:,} AI crawler bytes ({pct}%).",
                    target=first_source,
                    count=training_scraper_reqs,
                    evidence={
                        "training_scraper_bytes": training_scraper_bytes,
                        "total_ai_bytes": total_ai_bytes,
                        "pct": pct,
                    },
                )
            )

    # Deterministic ordering: severity (error -> warning -> info), rule_id, bot
    sev_rank = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.rule_id, f.bot, f.target))

    total_lines = sum(int(m.get("total_lines", 0)) for m in files_meta)
    parsed_entries = sum(int(m.get("parsed_entries", 0)) for m in files_meta)
    parse_errors = sum(int(m.get("parse_errors", 0)) for m in files_meta)

    report = AnalysisReport(
        files=files_meta,
        total_lines=total_lines,
        parsed_entries=parsed_entries,
        parse_errors=parse_errors,
        ai_bot_requests=ai_requests,
        non_bot_requests=non_bot_requests,
        total_ai_bytes=total_ai_bytes,
        ip_mode=ip_mode,
        registry_version=REGISTRY_VERSION,
        bot_stats=bot_stats,
        findings=findings,
        crosschecks=crosschecks,
    )
    # In-memory only (never serialized): raw client IPs and UA tokens for --export-waf.
    report.block_ips = sorted(block_ips)  # type: ignore[attr-defined]
    report.block_user_agents = sorted(block_uas)  # type: ignore[attr-defined]
    report.honeypot_paths = list(traps)  # type: ignore[attr-defined]
    report.unparsed_files = unparsed_files  # type: ignore[attr-defined]
    return report


def analyze_files(
    targets: list[str | Path],
    *,
    input_format: str = "auto",
    ip_mode: str = "hash",
    robots_path: str | Path | None = None,
    sitemap_path: str | Path | None = None,
    llms_txt_path: str | Path | None = None,
    ip_ranges_path: str | Path | None = None,
    storm_rpm: int = 60,
    honeypot_paths: list[str] | None = None,
    rdns_verifier: Any | None = None,
    ip_ranges_data: dict[str, Any] | None = None,
) -> AnalysisReport:
    """Discover and stream-analyze one or more log files or directories."""
    paths = discover_log_files(targets)
    privacy = IPPrivacy(mode=ip_mode)
    robots = RobotsPolicy.from_file(robots_path) if robots_path else None
    sitemap = SitemapIndex.from_file(sitemap_path) if sitemap_path else None
    llms_txt = LlmsTxtPolicy.from_file(llms_txt_path) if llms_txt_path else None
    if ip_ranges_path:
        ip_verifier = IPRangeVerifier.from_file(ip_ranges_path)
    elif ip_ranges_data is not None:
        ip_verifier = IPRangeVerifier.from_dict(ip_ranges_data)
    else:
        ip_verifier = None

    files_meta: list[dict[str, Any]] = []

    def _entry_gen() -> Iterable[LogEntry]:
        for p in paths:
            meta: dict[str, Any] = {}
            files_meta.append(meta)
            yield from iter_file(p, input_format=input_format, privacy=privacy, stats_out=meta)

    return analyze_entries(
        _entry_gen(),
        files_meta=files_meta,
        ip_mode=ip_mode,
        robots=robots,
        sitemap=sitemap,
        llms_txt=llms_txt,
        ip_verifier=ip_verifier,
        storm_rpm=storm_rpm,
        honeypot_paths=honeypot_paths,
        rdns_verifier=rdns_verifier,
    )


def analyze_text(
    text: str,
    *,
    source_file: str = "<inline>",
    input_format: str = "auto",
    ip_mode: str = "hash",
    robots_text: str | None = None,
    sitemap_text: str | None = None,
    llms_txt_text: str | None = None,
    ip_ranges_data: dict[str, Any] | None = None,
    storm_rpm: int = 60,
    honeypot_paths: list[str] | None = None,
    rdns_verifier: Any | None = None,
) -> AnalysisReport:
    """Analyze inline log text (used by tests and MCP server)."""
    privacy = IPPrivacy(mode=ip_mode)
    robots = RobotsPolicy.from_text(robots_text) if robots_text is not None else None
    sitemap = SitemapIndex.from_text(sitemap_text) if sitemap_text is not None else None
    llms_txt = LlmsTxtPolicy.from_text(llms_txt_text) if llms_txt_text is not None else None
    ip_verifier = IPRangeVerifier.from_dict(ip_ranges_data) if ip_ranges_data is not None else None

    meta: dict[str, Any] = {}
    stream = io.StringIO(text)
    entries = list(iter_stream(stream, source_file=source_file, input_format=input_format, privacy=privacy, stats_out=meta))
    return analyze_entries(
        entries,
        files_meta=[meta],
        ip_mode=ip_mode,
        robots=robots,
        sitemap=sitemap,
        llms_txt=llms_txt,
        ip_verifier=ip_verifier,
        storm_rpm=storm_rpm,
        honeypot_paths=honeypot_paths,
        rdns_verifier=rdns_verifier,
    )
