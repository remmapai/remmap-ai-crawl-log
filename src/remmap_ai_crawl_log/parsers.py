"""Streaming multi-format log parsers with privacy-by-design IP handling.

Supports:
- nginx / Apache Combined and Common Log Format
- Cloudflare Logpush JSON / NDJSON
- AWS CloudFront standard TSV logs
- AWS Application Load Balancer and S3 server access logs
- HAProxy HTTP logs
- Microsoft IIS W3C Extended logs
- Envoy access logs (default text and JSON)
- Fastly JSON and Akamai DataStream JSON logs
- Plain files, directories, and .gz compressed logs
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, TextIO
from urllib.parse import unquote, urlsplit

from .models import LogEntry

SUPPORTED_FORMATS = (
    "auto", "nginx", "apache", "cloudflare", "cloudfront",
    "alb", "s3", "haproxy", "iis", "envoy", "fastly", "akamai",
)

# nginx / Apache Combined or Common Log Format
_CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3}|-)\s+'
    r'(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

_LOG_EXTENSIONS = {".log", ".txt", ".json", ".ndjson", ".jsonl", ".tsv", ".csv", ".gz"}


class IPPrivacy:
    """Sanitizes client IP addresses according to privacy mode."""

    def __init__(self, mode: str = "hash", salt: bytes | None = None) -> None:
        if mode not in ("hash", "drop", "keep"):
            raise ValueError(f"Unsupported ip_mode: {mode!r} (expected 'hash', 'drop', or 'keep')")
        self.mode = mode
        self._salt = salt if salt is not None else secrets.token_bytes(16)
        self._cache: dict[str, str] = {}

    def sanitize(self, raw_ip: str) -> str:
        if not raw_ip or raw_ip == "-":
            return ""
        if self.mode == "drop":
            return ""
        if self.mode == "keep":
            return raw_ip
        cached = self._cache.get(raw_ip)
        if cached is not None:
            return cached
        digest = hashlib.sha256(self._salt + raw_ip.encode("utf-8")).hexdigest()[:16]
        val = f"sha256:{digest}"
        self._cache[raw_ip] = val
        return val


def _split_uri(uri: str) -> tuple[str, str]:
    if not uri or uri == "-":
        return "/", ""
    # Handle full URLs (e.g. http://example.com/a?b=1) or relative paths (/a?b=1)
    parsed = urlsplit(uri)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path, parsed.query


def _parse_clf_time(raw: str) -> datetime | None:
    if not raw:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _parse_cf_time(val: Any) -> datetime | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        num = float(val)
        # Cloudflare EdgeStartTimestamp is often epoch nanoseconds (1e18), ms (1e12), or s (1e9)
        if num > 1e15:
            num /= 1e9
        elif num > 1e12:
            num /= 1e3
        try:
            return datetime.fromtimestamp(num, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return _parse_cf_time(int(s))
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            return None
    return None


def _parse_clf_line(
    line: str,
    *,
    source_file: str,
    line_number: int,
    fmt_label: str,
    privacy: IPPrivacy,
) -> LogEntry | None:
    m = _CLF_RE.match(line)
    if not m:
        return None
    raw_ip = m.group("ip")
    req = m.group("request")
    parts = req.split(" ")
    method = parts[0].upper() if parts and parts[0] else "GET"
    uri = parts[1] if len(parts) >= 2 else "/"
    path, query = _split_uri(uri)
    status_s = m.group("status")
    status = int(status_s) if status_s.isdigit() else 0
    bytes_s = m.group("bytes")
    bytes_sent = int(bytes_s) if bytes_s.isdigit() else 0
    referer = m.group("referer") or ""
    if referer == "-":
        referer = ""
    ua = m.group("ua") or ""
    if ua == "-":
        ua = ""
    return LogEntry(
        timestamp=_parse_clf_time(m.group("time")),
        client_ip=privacy.sanitize(raw_ip),
        method=method,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        user_agent=ua,
        referer=referer,
        source_file=source_file,
        line_number=line_number,
        log_format=fmt_label,
        raw_ip=raw_ip,
    )


def _parse_cloudflare_obj(
    obj: dict[str, Any],
    *,
    source_file: str,
    line_number: int,
    privacy: IPPrivacy,
) -> LogEntry | None:
    if not isinstance(obj, dict):
        return None
    raw_ip = str(obj.get("ClientIP") or obj.get("client_ip") or obj.get("ip") or "")
    uri = str(
        obj.get("ClientRequestURI")
        or obj.get("ClientRequestPath")
        or obj.get("uri")
        or obj.get("path")
        or "/"
    )
    path, query = _split_uri(uri)
    if not query and obj.get("ClientRequestQuery"):
        query = str(obj["ClientRequestQuery"]).lstrip("?")
    method = str(obj.get("ClientRequestMethod") or obj.get("method") or "GET").upper()
    status_raw = obj.get("EdgeResponseStatus", obj.get("OriginResponseStatus", obj.get("status", 0)))
    try:
        status = int(status_raw)
    except (TypeError, ValueError):
        status = 0
    bytes_raw = obj.get("EdgeResponseBytes", obj.get("EdgeResponseBodyBytes", obj.get("bytes", 0)))
    try:
        bytes_sent = int(bytes_raw)
    except (TypeError, ValueError):
        bytes_sent = 0
    ua = str(obj.get("ClientRequestUserAgent") or obj.get("user_agent") or "")
    referer = str(obj.get("ClientRequestReferer") or obj.get("referer") or "")
    host = str(obj.get("ClientRequestHost") or obj.get("host") or "")
    ts = _parse_cf_time(obj.get("EdgeStartTimestamp") or obj.get("EdgeEndTimestamp") or obj.get("timestamp"))
    score_raw = obj.get("BotScore", obj.get("botScore", obj.get("bot_score")))
    bot_score: int | None = None
    if score_raw not in (None, ""):
        try:
            bot_score = int(score_raw)
        except (TypeError, ValueError):
            bot_score = None
    asn_raw = obj.get("ClientASN", obj.get("clientASN", obj.get("client_asn", "")))
    ja3 = str(obj.get("JA3Hash") or obj.get("ja3Hash") or obj.get("ja3") or "")
    ja4 = str(obj.get("JA4") or obj.get("JA4Hash") or obj.get("ja4") or "")
    return LogEntry(
        timestamp=ts,
        client_ip=privacy.sanitize(raw_ip),
        method=method,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        user_agent=ua,
        referer=referer,
        host=host,
        source_file=source_file,
        line_number=line_number,
        log_format="cloudflare",
        raw_ip=raw_ip,
        bot_score=bot_score,
        client_asn="" if asn_raw in (None, "") else str(asn_raw),
        ja3=ja3,
        ja4=ja4,
    )


_DEFAULT_CLOUDFRONT_FIELDS = [
    "date",
    "time",
    "x-edge-location",
    "sc-bytes",
    "c-ip",
    "cs-method",
    "cs(Host)",
    "cs-uri-stem",
    "sc-status",
    "cs(Referer)",
    "cs(User-Agent)",
    "cs-uri-query",
]


def _decode_cloudfront_str(val: str) -> str:
    if not val or val == "-":
        return ""
    # CloudFront double-encodes spaces/special chars in User-Agent (%2520 or %20)
    decoded = unquote(val)
    if "%20" in decoded or "%2F" in decoded or "%3B" in decoded:
        decoded = unquote(decoded)
    return decoded


def _parse_cloudfront_line(
    line: str,
    fields: list[str],
    *,
    source_file: str,
    line_number: int,
    privacy: IPPrivacy,
) -> LogEntry | None:
    cols = line.split("\t")
    if len(cols) < 9:
        return None
    row = {fields[i]: cols[i] for i in range(min(len(fields), len(cols)))}
    date_s = row.get("date", "")
    time_s = row.get("time", "")
    ts: datetime | None = None
    if date_s and time_s:
        try:
            ts = datetime.strptime(f"{date_s} {time_s}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
    raw_ip = row.get("c-ip", "")
    method = (row.get("cs-method", "GET") or "GET").upper()
    stem = row.get("cs-uri-stem", "/") or "/"
    query = row.get("cs-uri-query", "")
    if query == "-":
        query = ""
    path, stem_q = _split_uri(stem)
    if stem_q and not query:
        query = stem_q
    status_s = row.get("sc-status", "0")
    status = int(status_s) if status_s.isdigit() else 0
    bytes_s = row.get("sc-bytes", "0")
    bytes_sent = int(bytes_s) if bytes_s.isdigit() else 0
    ua = _decode_cloudfront_str(row.get("cs(User-Agent)", ""))
    referer = _decode_cloudfront_str(row.get("cs(Referer)", ""))
    host = row.get("cs(Host)", "")
    if host == "-":
        host = ""
    return LogEntry(
        timestamp=ts,
        client_ip=privacy.sanitize(raw_ip),
        method=method,
        path=path,
        query=query,
        status=status,
        bytes_sent=bytes_sent,
        user_agent=ua,
        referer=referer,
        host=host,
        source_file=source_file,
        line_number=line_number,
        log_format="cloudfront",
        raw_ip=raw_ip,
    )


def detect_format_from_sample(lines: list[str]) -> str:
    """Detect log format from initial non-empty lines."""
    from . import formats as F

    stripped = [raw.strip() for raw in lines if raw.strip()]
    if F.is_iis_header(stripped):
        return "iis"
    for s in stripped:
        if s.startswith("#Version:") or s.startswith("#Fields:"):
            return "cloudfront"
        if s.startswith("#"):
            continue
        if s.startswith("{") or s.startswith("["):
            obj: Any = None
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                if s.startswith("[") and F.looks_like_envoy_text(s):
                    return "envoy"
                if s.startswith("["):
                    return "cloudflare"  # JSON array document (possibly multi-line)
                # NDJSON line longer than nothing; try next line
                continue
            if s.startswith("[") and F.looks_like_envoy_text(s):
                return "envoy"
            if isinstance(obj, list):
                obj = obj[0] if obj else None
            kind = F.classify_json_object(obj)
            return kind or "json-unknown"
        if s.startswith("#Version:") or s.startswith("#Fields:"):
            return "cloudfront"
        if "\t" in s and len(s.split("\t")) >= 9 and re.match(r"^\d{4}-\d{2}-\d{2}\t\d{2}:\d{2}:\d{2}\t", s):
            return "cloudfront"
        if F.looks_like_alb(s):
            return "alb"
        if F.looks_like_s3(s):
            return "s3"
        if F.looks_like_haproxy(s):
            return "haproxy"
        if F.looks_like_envoy_text(s):
            return "envoy"
        if F.looks_like_iis_row(s):
            return "iis"
        if _CLF_RE.match(s):
            return "nginx"
    return "nginx"


_JSON_FORMATS = ("cloudflare", "fastly", "akamai", "json-unknown")


def iter_stream(
    stream: TextIO,
    *,
    source_file: str = "<stdin>",
    input_format: str = "auto",
    privacy: IPPrivacy | None = None,
    stats_out: dict[str, Any] | None = None,
) -> Iterator[LogEntry]:
    """Stream-parse a text log stream into LogEntry records."""
    from . import formats as F

    if input_format not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported input format: {input_format!r}")
    priv = privacy or IPPrivacy("hash")
    buffered: list[str] = []
    if input_format == "auto":
        for _ in range(25):
            line = stream.readline()
            if not line:
                break
            buffered.append(line)
        detected = detect_format_from_sample(buffered)
    else:
        detected = input_format

    fmt_label = detected if detected in SUPPORTED_FORMATS and detected != "auto" else "unknown"
    if detected == "json-unknown":
        fmt_label = "unknown"

    total_lines = 0
    parsed = 0
    errors = 0

    def _all_lines() -> Iterator[tuple[int, str]]:
        idx = 0
        for b in buffered:
            idx += 1
            yield idx, b
        for line in stream:
            idx += 1
            yield idx, line

    json_like = detected in _JSON_FORMATS or (detected == "envoy")
    if json_like:
        # Decide JSON vs text for envoy by looking at the first content line.
        first_non_empty = ""
        if not buffered:
            for _ in range(25):
                line = stream.readline()
                if not line:
                    break
                buffered.append(line)
        for b in buffered:
            if b.strip():
                first_non_empty = b.strip()
                break
        if detected == "envoy" and not first_non_empty.startswith(("{", "[{")) and not (first_non_empty.startswith("[") and first_non_empty[1:2] in ("{", "]", "", "\n")):
            json_like = False

    if json_like:
        def _parse_json_obj(obj: Any, line_no: int) -> LogEntry | None:
            kind = detected
            if kind == "json-unknown":
                return None
            if kind == "cloudflare":
                if F.classify_json_object(obj) is None:
                    return None
                return _parse_cloudflare_obj(obj, source_file=source_file, line_number=line_no, privacy=priv)
            if kind == "fastly":
                return F.parse_fastly_json(obj, source_file=source_file, line_number=line_no, privacy=priv)
            if kind == "akamai":
                return F.parse_akamai_json(obj, source_file=source_file, line_number=line_no, privacy=priv)
            if kind == "envoy":
                return F.parse_envoy_json(obj, source_file=source_file, line_number=line_no, privacy=priv)
            return None

        if first_non_empty.startswith("["):
            full_text = "".join(buffered) + stream.read()
            total_lines = full_text.count("\n") + (1 if full_text and not full_text.endswith("\n") else 0)
            try:
                arr = json.loads(full_text)
                if isinstance(arr, list):
                    for i, obj in enumerate(arr, start=1):
                        entry = _parse_json_obj(obj, i)
                        if entry is not None:
                            parsed += 1
                            yield entry
                        else:
                            errors += 1
                else:
                    errors += 1
            except json.JSONDecodeError:
                errors += 1
        else:
            for line_no, raw in _all_lines():
                s = raw.strip()
                if not s:
                    continue
                total_lines += 1
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError:
                    errors += 1
                    continue
                entry = _parse_json_obj(obj, line_no)
                if entry is not None:
                    parsed += 1
                    yield entry
                else:
                    errors += 1
    elif detected == "cloudfront":
        cf_fields = list(_DEFAULT_CLOUDFRONT_FIELDS)
        for line_no, raw in _all_lines():
            s = raw.rstrip("\r\n")
            if not s:
                continue
            if s.startswith("#Fields:"):
                cf_fields = s[len("#Fields:") :].strip().split()
                continue
            if s.startswith("#"):
                continue
            total_lines += 1
            entry = _parse_cloudfront_line(
                s, cf_fields, source_file=source_file, line_number=line_no, privacy=priv
            )
            if entry is not None:
                parsed += 1
                yield entry
            else:
                errors += 1
    elif detected == "iis":
        fields = list(F.IIS_DEFAULT_FIELDS)
        for line_no, raw in _all_lines():
            s = raw.strip()
            if not s:
                continue
            if s.lower().startswith("#fields:"):
                fields = s[len("#fields:"):].strip().split()
                continue
            if s.startswith("#"):
                continue
            total_lines += 1
            entry = F.parse_iis_line(s, fields, source_file=source_file, line_number=line_no, privacy=priv)
            if entry is not None:
                parsed += 1
                yield entry
            else:
                errors += 1
    else:
        line_parsers = {
            "alb": F.parse_alb_line,
            "s3": F.parse_s3_line,
            "haproxy": F.parse_haproxy_line,
            "envoy": F.parse_envoy_text_line,
        }
        parser = line_parsers.get(detected)
        for line_no, raw in _all_lines():
            s = raw.strip()
            if not s:
                continue
            if s.startswith("#") and detected in ("nginx", "apache"):
                continue
            total_lines += 1
            if parser is not None:
                entry = parser(s, source_file=source_file, line_number=line_no, privacy=priv)
            else:
                entry = _parse_clf_line(
                    s,
                    source_file=source_file,
                    line_number=line_no,
                    fmt_label=fmt_label if fmt_label in ("nginx", "apache") else "nginx",
                    privacy=priv,
                )
            if entry is not None:
                parsed += 1
                yield entry
            else:
                errors += 1

    if stats_out is not None:
        stats_out["path"] = source_file
        stats_out["format"] = fmt_label
        stats_out["total_lines"] = total_lines
        stats_out["parsed_entries"] = parsed
        stats_out["parse_errors"] = errors


def iter_file(
    path: str | Path,
    *,
    input_format: str = "auto",
    privacy: IPPrivacy | None = None,
    stats_out: dict[str, Any] | None = None,
) -> Iterator[LogEntry]:
    """Stream-parse a plain or .gz log file."""
    p = Path(path)
    if p.suffix.lower() == ".gz":
        with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
            yield from iter_stream(
                fh,
                source_file=str(p),
                input_format=input_format,
                privacy=privacy,
                stats_out=stats_out,
            )
    else:
        with p.open("rt", encoding="utf-8", errors="replace") as fh:
            yield from iter_stream(
                fh,
                source_file=str(p),
                input_format=input_format,
                privacy=privacy,
                stats_out=stats_out,
            )


def discover_log_files(targets: list[str | Path]) -> list[Path]:
    """Expand file and directory targets into a sorted list of log file paths."""
    found: list[Path] = []
    for raw in targets:
        p = Path(raw)
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if any(part.startswith(".") for part in child.relative_to(p).parts):
                    continue
                if child.suffix.lower() in _LOG_EXTENSIONS or ".log." in child.name.lower():
                    found.append(child)
        else:
            raise FileNotFoundError(f"Log path not found: {p}")
    return found
