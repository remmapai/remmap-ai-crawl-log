# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `remmap-ai-crawl-log`, please report it privately to **contact@remmap.com** instead of opening a public issue.

Please include:
- A description of the issue and its potential impact.
- Steps to reproduce or a minimal sample input.
- Affected version(s).

## Privacy & Offline Guarantee

- `remmap-ai-crawl-log` runs 100% locally with zero network calls and zero third-party runtime dependencies.
- Client IP addresses are salted-SHA-256 hashed (per-run random salt) or dropped by default so raw IP PII never appears in generated reports unless `--keep-ips` is explicitly passed.
