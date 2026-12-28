> **Archived — Consolidated into Flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.14.0+`)**
>
> All rules, detection logic, and capabilities from `remmap-ai-crawl-log` are now built directly into the unified modular [`remmap`](https://github.com/remmapai/remmap) CLI and MCP server via `remmap crawl-log (network module)`.
> Install once: `pip install remmap` or `brew install remmapai/tap/remmap`.

# remmap-ai-crawl-log

Zero-dependency, offline AI crawler log analyzer for **nginx**, **Apache**, **Cloudflare Logpush**, **AWS CloudFront**, **AWS ALB**, **S3 server access**, **HAProxy**, **IIS**, **Envoy**, **Fastly**, and **Akamai** access logs.

Inspect how AI crawlers (`GPTBot`, `ClaudeBot`, `PerplexityBot`, `OAI-SearchBot`, `Applebot-Extended`, `Bytespider`, and 14 more) interact with your site—locally, with zero log uploads and privacy-by-design IP handling.

## Features

- **Streaming multi-format log parsers** (plain files, recursive directories, and `.gz` archives):
  - nginx / Apache Combined & Common Log Format
  - Cloudflare Logpush JSON & NDJSON
  - AWS CloudFront standard TSV logs
  - AWS Application Load Balancer access logs
  - AWS S3 server access logs
  - HAProxy HTTP logs
  - Microsoft IIS W3C Extended logs
  - Envoy access logs (default text and JSON)
  - Fastly JSON and Akamai DataStream JSON logs
- **No silent misses**: a non-empty log that yields zero parsed entries, or where more than half the lines fail to parse, raises `ACL017`. `--strict` exits non-zero in that case.
- **Encoded-path hardening**: request paths are percent-decoded iteratively (bounded, so double-encoding such as `%252e` is unwound) and normalized before sensitive-path and `robots.txt` checks. `ACL018` flags traversal and encoded-path evasion.
- **Disguised scraper detection (`ACL019`)**: uses Cloudflare `BotScore`, `ClientASN`, `JA3Hash`, and `JA4` together with burst cadence, systematic crawling without static assets, and 403/404 ratios, including JA4 fingerprints shared across rotating client IPs.
- **Honeypot / trap URLs (`ACL020`)**: `--honeypot-paths` flags any client that requests a trap URL.
- **Block-rule export**: `--export-waf {cloudflare,nginx,nftables,robots}` writes ready-to-review block rules for spoofed or abusive crawlers.
- **Optional reverse DNS (`--verify-rdns`)**: off by default. Forward-confirmed reverse DNS against official crawler domains (`ACL021`).
- **Bundled official IP ranges**: `--bundled-ranges` verifies declared crawlers against a bundled snapshot of published ranges. `refresh-ranges --output FILE` downloads the current lists.
- **Privacy by design**: client IPs are salted-SHA-256 hashed (per-run random salt) or dropped by default. Raw IPs are never written to reports unless `--keep-ips` is explicitly passed.
- **Versioned AI crawler registry (`2026.12`)**: 20 known AI bots categorized into `training`, `search`, `user-fetch`, and `scraper`.
- **Offline CIDR IP verification (`--ip-ranges`)**: verify claimed bot User-Agents against published IP ranges to flag spoofed crawlers.
- **Policy & discovery cross-checks**:
  - `--robots`: RFC 9309 `robots.txt` compliance (detects bots ignoring `Disallow:` rules and training bots without explicit directives)
  - `--sitemap`: `sitemap.xml` / `.xml.gz` crawl-budget waste and orphan URL detection
  - `--llms-txt`: measures whether AI bots fetch `/llms.txt` and its curated links
- **21 audit rules (`ACL001`–`ACL021`)** covering spoofed UAs, `robots.txt` violations, sensitive path probing (`/.env`, `/.git`, `/wp-admin`), 403 silent blocks, 429 rate limits, crawl storms, 404/5xx spikes, redirect chains, bandwidth share, and query-string traps.
- **6 output formats**: `text`, `json`, `markdown`, standalone `html` (zero external CDNs/scripts), `csv`, and `sarif` (SARIF 2.1.0 for GitHub Code Scanning).
- **CI baselines & GitHub Action**: `--baseline`, `--write-baseline`, `--fail-on`, and composite `action.yml`.
- **Offline MCP stdio server**: `remmap-ai-crawl-log-mcp` / `remmap-ai-crawl-log --mcp`.

## Installation

Requires Python 3.10+ (zero runtime dependencies):

```bash
pip install remmap-ai-crawl-log
```

## Quick Start

```bash
# Analyze a single log file or directory of .gz logs
remmap-ai-crawl-log analyze /var/log/nginx/access.log.gz \
  --robots ./robots.txt \
  --sitemap ./sitemap.xml \
  --llms-txt ./llms.txt \
  --ip-ranges ./ip-ranges.json

# Generate a standalone HTML report
remmap-ai-crawl-log analyze examples/nginx-sample.log \
  --robots examples/robots.txt \
  --format html --output report.html --fail-on none

# Generate SARIF 2.1.0 for GitHub Code Scanning
remmap-ai-crawl-log analyze examples/ \
  --robots examples/robots.txt \
  --format sarif --output crawl.sarif --fail-on error

# Drop client IPs completely
remmap-ai-crawl-log analyze access.log --ip-mode drop

# List supported AI bots and audit rules
remmap-ai-crawl-log list-bots
remmap-ai-crawl-log list-rules
```

## Audit Rules

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `ACL001` | error | authenticity | Spoofed AI bot User-Agent (IP outside verified CIDR ranges) |
| `ACL002` | error | compliance | AI bot ignoring `robots.txt` `Disallow` rules |
| `ACL003` | error | security | Sensitive path probing (`/.env`, `/.git`, `/wp-admin`, etc.) |
| `ACL004` | warning | availability | High rate of 403 Forbidden (silent block) |
| `ACL005` | warning | availability | HTTP 429 rate limiting triggered |
| `ACL006` | warning | performance | AI crawl storm / per-minute rate anomaly |
| `ACL007` | warning | crawl-budget | Heavy crawling of paths absent from `sitemap.xml` |
| `ACL008` | info | ai-discovery | AI bots never fetched `/llms.txt` |
| `ACL009` | info | ai-discovery | `llms.txt` linked URLs ignored by AI crawlers |
| `ACL010` | warning | crawl-budget | High 404 Not Found rate |
| `ACL011` | error | reliability | HTTP 5xx server errors served to AI crawler |
| `ACL012` | warning | governance | Training bot traffic without explicit `robots.txt` policy |
| `ACL013` | info | crawl-budget | Excessive 3xx redirects |
| `ACL014` | warning | cost | High bandwidth share consumed by training/scraper bots |
| `ACL015` | info | crawl-budget | Query-string / faceted URL crawl trap |
| `ACL016` | info | security | Non-GET/HEAD HTTP methods used by AI crawler |
| `ACL017` | warning | coverage | Unrecognized or unparsed log format |
| `ACL018` | error | security | Path traversal or encoded path probing |
| `ACL019` | warning | security | Disguised or residential-proxy scraper behavior |
| `ACL020` | error | security | Honeypot / trap URL accessed |
| `ACL021` | error | authenticity | Reverse DNS verification failed for declared crawler |

## Baselines & CI Gating

```bash
# Record current findings as a baseline
remmap-ai-crawl-log analyze logs/ --write-baseline crawl-baseline.json --fail-on none

# Fail CI only on new findings at or above warning severity
remmap-ai-crawl-log analyze logs/ --baseline crawl-baseline.json --fail-on warning
```

## GitHub Action

```yaml
- uses: remmapai/remmap-ai-crawl-log@v0.2.0
  with:
    path: logs/
    robots: robots.txt
    sitemap: sitemap.xml
    llms-txt: llms.txt
    ip-ranges: ip-ranges.json
    fail-on: error
    sarif-file: ai-crawl.sarif
```

## MCP Server Mode

Run the offline stdio MCP server:

```bash
remmap-ai-crawl-log-mcp
# or
remmap-ai-crawl-log --mcp
```

Exposed tools: `analyze_crawl_log_text`, `analyze_crawl_log_file`, `list_ai_bots`, `match_user_agent`, and `list_audit_rules`.

## License

MIT — see [LICENSE](LICENSE).
