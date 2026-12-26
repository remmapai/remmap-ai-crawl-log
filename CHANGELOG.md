# Changelog

## 0.2.0 — 2026-12-26

- Added `ACL017`: non-empty logs with zero parsed entries, or with more than 50% parse errors, now raise a warning instead of appearing clean. `--strict` exits non-zero.
- Added native parsers for AWS ALB, AWS S3 server access logs, HAProxy HTTP, IIS W3C Extended, Envoy (default text and JSON), Fastly JSON, and Akamai DataStream JSON.
- Request paths are iteratively percent-decoded and normalized before `ACL003` and `robots.txt` checks, closing `%2e`, `%252e`, and `..%2f` bypasses. Added `ACL018` for path traversal and encoded-path probing.
- Cloudflare `BotScore`, `ClientASN`, `JA3Hash`, and `JA4` are parsed. Added `ACL019` for disguised browser-UA scrapers and residential-proxy fleets sharing a JA4 fingerprint.
- Added `--honeypot-paths` and `ACL020` for trap-URL hits, plus `--export-waf {cloudflare,nginx,nftables,robots}`.
- Added optional `--verify-rdns` forward-confirmed reverse DNS (`ACL021`), a bundled snapshot of officially published crawler IP ranges (`--bundled-ranges`), and `refresh-ranges`.
- 21 audit rules (`ACL001`–`ACL021`).

## 0.1.0 — 2026-12-26

- Initial release of `remmap-ai-crawl-log`.
- Streaming log parsers for nginx/Apache (Combined & Common), Cloudflare Logpush (JSON & NDJSON), and AWS CloudFront (TSV), with plain files, recursive directories, and `.gz` support.
- Privacy-by-design client IP handling (per-run salted SHA-256 hash or drop by default; opt-in `--keep-ips`).
- Versioned AI crawler registry (`2026.12`, 20 bots across `training`, `search`, `user-fetch`, and `scraper` categories) plus offline CIDR IP-range verification.
- Cross-checks for `robots.txt` (RFC 9309), `sitemap.xml` (`.xml` / `.xml.gz`), and `llms.txt`.
- 16 deterministic audit rules (`ACL001`–`ACL016`).
- Output formats: `text`, `json`, `markdown`, standalone `html`, `csv`, and `sarif` (SARIF 2.1.0).
- CI baseline gating (`--baseline`, `--write-baseline`, `--fail-on`), GitHub Action (`action.yml`), and offline stdio MCP server (`remmap-ai-crawl-log-mcp`).
