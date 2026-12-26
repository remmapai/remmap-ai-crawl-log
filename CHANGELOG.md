# Changelog

## 0.1.0 — 2026-12-26

- Initial release of `remmap-ai-crawl-log`.
- Streaming log parsers for nginx/Apache (Combined & Common), Cloudflare Logpush (JSON & NDJSON), and AWS CloudFront (TSV), with plain files, recursive directories, and `.gz` support.
- Privacy-by-design client IP handling (per-run salted SHA-256 hash or drop by default; opt-in `--keep-ips`).
- Versioned AI crawler registry (`2026.12`, 20 bots across `training`, `search`, `user-fetch`, and `scraper` categories) plus offline CIDR IP-range verification.
- Cross-checks for `robots.txt` (RFC 9309), `sitemap.xml` (`.xml` / `.xml.gz`), and `llms.txt`.
- 16 deterministic audit rules (`ACL001`–`ACL016`).
- Output formats: `text`, `json`, `markdown`, standalone `html`, `csv`, and `sarif` (SARIF 2.1.0).
- CI baseline gating (`--baseline`, `--write-baseline`, `--fail-on`), GitHub Action (`action.yml`), and offline stdio MCP server (`remmap-ai-crawl-log-mcp`).
