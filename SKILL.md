---
name: remmap-ai-crawl-log
description: Analyze web server access logs (nginx, Apache, Cloudflare Logpush, AWS CloudFront, ALB, S3, HAProxy, IIS, Envoy, Fastly, Akamai) locally for AI crawler traffic, spoofed User-Agents, and robots.txt/sitemap.xml/llms.txt compliance.
---

# remmap-ai-crawl-log

Use this tool when auditing AI crawler traffic in server or CDN access logs without uploading logs to external services.

## Commands

- `remmap-ai-crawl-log analyze <path> [--robots robots.txt] [--sitemap sitemap.xml] [--llms-txt llms.txt] [--ip-ranges ip-ranges.json] [--format text|json|markdown|html|csv|sarif]`
- `remmap-ai-crawl-log list-bots [--category training|search|user-fetch|scraper]`
- `remmap-ai-crawl-log list-rules`
- `remmap-ai-crawl-log-mcp` (offline stdio MCP server)

## Privacy

Client IPs are hashed with a per-run random salt or dropped by default. Pass `--keep-ips` only when raw IP addresses are explicitly required.
