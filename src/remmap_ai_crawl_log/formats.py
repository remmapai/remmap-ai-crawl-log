"""Parsers for additional production access-log formats.

Supported here:
- AWS Application Load Balancer (ALB) access logs
- AWS S3 server access logs
- HAProxy HTTP logs (default format, optional syslog prefix, captured headers)
- Microsoft IIS W3C Extended log files
- Envoy access logs (default text format and JSON)
- Fastly JSON logs (customer-defined field names, common variants)
- Akamai DataStream 2 JSON logs
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from .models import LogEntry
from .parsers import IPPrivacy, _parse_cf_time, _parse_clf_time, _split_uri

EXTRA_FORMATS = ("alb", "s3", "haproxy", "iis", "envoy", "fastly", "akamai")


def _to_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    s = str(val).strip()
    if s in ("", "-"):
        return default
    try:
        return int(float(s))
    except ValueError:
        return default


def _clean(val: Any) -> str:
    if val is None:
        return ""
    s = str(val)
    return "" if s == "-" else s


def _strip_port(addr: str) -> str:
    addr = (addr or "").strip()
    if not addr or addr == "-":
        return ""
    if addr.startswith("["):
        end = addr.find("]")
        return addr[1:end] if end > 0 else addr
    if addr.count(":") == 1 and "." in addr:
        return addr.split(":", 1)[0]
    return addr


def _first_xff(val: str) -> str:
    if not val or val == "-":
        return ""
    return _strip_port(val.split(",")[0].strip())


def _split_request(req: str) -> tuple[str, str]:
    parts = (req or "").split(" ")
    method = parts[0].upper() if parts and parts[0] else "GET"
    uri = parts[1] if len(parts) >= 2 else "/"
    return method, uri


def _entry(
    *,
    ts: datetime | None,
    raw_ip: str,
    method: str,
    uri: str,
    status: int,
    bytes_sent: int,
    ua: str,
    referer: str = "",
    host: str = "",
    query: str = "",
    source_file: str,
    line_number: int,
    log_format: str,
    privacy: IPPrivacy,
) -> LogEntry:
    path, q = _split_uri(uri)
    if not query:
        query = q
    return LogEntry(
        timestamp=ts,
        client_ip=privacy.sanitize(raw_ip),
        method=method or "GET",
        path=path,
        query=query.lstrip("?"),
        status=status,
        bytes_sent=bytes_sent,
        user_agent=ua,
        referer=referer,
        host=host,
        source_file=source_file,
        line_number=line_number,
        log_format=log_format,
        raw_ip=raw_ip,
    )


# --------------------------------------------------------------------------
# AWS ALB
# --------------------------------------------------------------------------

_ALB_START_RE = re.compile(
    r"^(?:http|https|h2|grpcs|ws|wss)\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+\S+\s+"
)


def looks_like_alb(line: str) -> bool:
    return bool(_ALB_START_RE.match(line))


def parse_alb_line(line: str, *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    if not looks_like_alb(line):
        return None
    try:
        tok = shlex.split(line)
    except ValueError:
        return None
    if len(tok) < 13:
        return None
    raw_ip = _strip_port(tok[3])
    method, uri = _split_request(tok[12])
    status = _to_int(tok[8])
    if status <= 0:
        status = _to_int(tok[9])
    ua = _clean(tok[13]) if len(tok) > 13 else ""
    host = ""
    try:
        host = urlsplit(uri).hostname or ""
    except ValueError:
        host = ""
    if not host and len(tok) > 18:
        host = _clean(tok[18])
    return _entry(
        ts=_parse_cf_time(tok[1]),
        raw_ip=raw_ip,
        method=method,
        uri=uri,
        status=status,
        bytes_sent=_to_int(tok[11]),
        ua=ua,
        host=host,
        source_file=source_file,
        line_number=line_number,
        log_format="alb",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# AWS S3 server access logs
# --------------------------------------------------------------------------

_S3_RE = re.compile(
    r'^(?P<owner>\S+)\s+(?P<bucket>\S+)\s+\[(?P<time>[^\]]+)\]\s+(?P<ip>\S+)\s+(?P<requester>\S+)\s+'
    r'(?P<reqid>\S+)\s+(?P<op>\S+)\s+(?P<key>\S+)\s+"(?P<request>[^"]*)"\s+(?P<status>\S+)\s+'
    r'(?P<error>\S+)\s+(?P<bytes>\S+)\s+(?P<objsize>\S+)\s+(?P<total>\S+)\s+(?P<turn>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)


def looks_like_s3(line: str) -> bool:
    m = _S3_RE.match(line)
    if not m:
        return False
    op = m.group("op")
    return "." in op and op.upper() == op


def parse_s3_line(line: str, *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    m = _S3_RE.match(line)
    if not m:
        return None
    req = m.group("request")
    method, uri = _split_request(req)
    if not req or req == "-":
        op = m.group("op")
        method = op.split(".")[1] if op.count(".") >= 2 else "GET"
        key = m.group("key")
        uri = "/" + ("" if key == "-" else key)
    return _entry(
        ts=_parse_clf_time(m.group("time")),
        raw_ip=_strip_port(m.group("ip")),
        method=method,
        uri=uri,
        status=_to_int(m.group("status")),
        bytes_sent=_to_int(m.group("bytes")),
        ua=_clean(m.group("ua")),
        referer=_clean(m.group("referer")),
        host=m.group("bucket"),
        source_file=source_file,
        line_number=line_number,
        log_format="s3",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# HAProxy HTTP
# --------------------------------------------------------------------------

_HAPROXY_RE = re.compile(
    r"(?:^|\s)(?P<client>\S+?):(?P<port>\d+)\s+\[(?P<time>\d{2}/\w{3}/\d{4}:[^\]]+)\]\s+"
    r"(?P<frontend>\S+)\s+(?P<backend>\S+/\S+)\s+"
    r"(?P<timers>[+\-]?\d+/[+\-]?\d+/[+\-]?\d+/[+\-]?\d+/[+\-]?\d+)\s+"
    r"(?P<status>-?\d{1,3})\s+(?P<bytes>[+\-]?\d+)\s+"
)


def looks_like_haproxy(line: str) -> bool:
    return bool(_HAPROXY_RE.search(line))


_UA_HINT_RE = re.compile(r"(?i)mozilla|bot|crawl|spider|curl|python|go-http|java|okhttp|wget")


def parse_haproxy_line(line: str, *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    m = _HAPROXY_RE.search(line)
    if not m:
        return None
    rest = line[m.end():]
    quoted = re.findall(r'"([^"]*)"', rest)
    request = ""
    for q in reversed(quoted):
        if re.match(r"^[A-Z]+\s+\S+", q) or q == "<BADREQ>":
            request = q
            break
    if not request:
        return None
    captured = re.findall(r"\{([^}]*)\}", rest)
    ua = ""
    referer = ""
    headers: list[str] = []
    for block in captured:
        if block.strip():
            headers.extend(h.strip() for h in block.split("|") if h.strip())
    for h in headers:
        if _UA_HINT_RE.search(h):
            ua = h
            break
    if len(headers) >= 2:
        referer = next((h for h in headers if h != ua), "")
    method, uri = _split_request(request)
    client = m.group("client")
    if client.startswith("[") and client.endswith("]"):
        client = client[1:-1]
    return _entry(
        ts=_parse_clf_time(m.group("time").split(".", 1)[0]),
        raw_ip=client,
        method=method,
        uri=uri,
        status=abs(_to_int(m.group("status"))),
        bytes_sent=max(_to_int(m.group("bytes")), 0),
        ua=ua,
        referer=referer,
        source_file=source_file,
        line_number=line_number,
        log_format="haproxy",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# IIS W3C Extended
# --------------------------------------------------------------------------

_IIS_ROW_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[A-Za-z]+\s+\S+")

IIS_DEFAULT_FIELDS = [
    "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port",
    "cs-username", "c-ip", "cs(User-Agent)", "cs(Referer)", "sc-status",
    "sc-substatus", "sc-win32-status", "time-taken",
]


def looks_like_iis_row(line: str) -> bool:
    return "\t" not in line and bool(_IIS_ROW_RE.match(line))


def is_iis_header(lines: list[str]) -> bool:
    for raw in lines:
        s = raw.strip()
        low = s.lower()
        if low.startswith("#software:") and "internet information services" in low:
            return True
        if low.startswith("#fields:"):
            fields = low[len("#fields:"):]
            if "x-edge-location" in fields:
                return False
            if any(f in fields for f in ("s-ip", "s-sitename", "sc-win32-status", "sc-substatus", "s-computername", "cs-username")):
                return True
    return False


def parse_iis_line(
    line: str, fields: list[str], *, source_file: str, line_number: int, privacy: IPPrivacy
) -> LogEntry | None:
    cols = line.split()
    if len(cols) < 5:
        return None
    row = {fields[i]: cols[i] for i in range(min(len(fields), len(cols)))}
    if "cs-method" not in row or "cs-uri-stem" not in row:
        return None
    date_s = row.get("date", "")
    time_s = row.get("time", "")
    ts = None
    if date_s and time_s:
        try:
            ts = datetime.strptime(f"{date_s} {time_s}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            ts = None
    return _entry(
        ts=ts,
        raw_ip=_strip_port(_clean(row.get("c-ip", ""))),
        method=(row.get("cs-method") or "GET").upper(),
        uri=unquote_plus(row.get("cs-uri-stem", "/") or "/"),
        query=_clean(row.get("cs-uri-query", "")),
        status=_to_int(row.get("sc-status")),
        bytes_sent=_to_int(row.get("sc-bytes")),
        ua=unquote_plus(_clean(row.get("cs(User-Agent)", ""))),
        referer=unquote_plus(_clean(row.get("cs(Referer)", ""))),
        host=_clean(row.get("cs-host", "")),
        source_file=source_file,
        line_number=line_number,
        log_format="iis",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# Envoy
# --------------------------------------------------------------------------

_ENVOY_TEXT_RE = re.compile(
    r'^\[(?P<time>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3}|0|-)\s+(?P<flags>\S+)\s+(?P<rx>\S+)\s+(?P<tx>\S+)'
    r'(?:\s+(?P<dur>\S+)\s+(?P<ust>\S+))?(?:\s+"(?P<xff>[^"]*)")?(?:\s+"(?P<ua>[^"]*)")?'
    r'(?:\s+"(?P<reqid>[^"]*)")?(?:\s+"(?P<host>[^"]*)")?'
)


def looks_like_envoy_text(line: str) -> bool:
    return bool(_ENVOY_TEXT_RE.match(line))


def parse_envoy_text_line(line: str, *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    m = _ENVOY_TEXT_RE.match(line)
    if not m:
        return None
    method, uri = _split_request(m.group("request"))
    return _entry(
        ts=_parse_cf_time(m.group("time").replace(" ", "T")),
        raw_ip=_first_xff(m.group("xff") or ""),
        method=method,
        uri=uri,
        status=_to_int(m.group("status")),
        bytes_sent=_to_int(m.group("tx")),
        ua=_clean(m.group("ua") or ""),
        host=_clean(m.group("host") or ""),
        source_file=source_file,
        line_number=line_number,
        log_format="envoy",
        privacy=privacy,
    )


def _pick(obj: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in obj and obj[k] not in (None, ""):
            return obj[k]
    lowered = {str(k).lower(): v for k, v in obj.items()}
    for k in keys:
        v = lowered.get(k.lower())
        if v not in (None, ""):
            return v
    return None


def is_envoy_json(obj: dict[str, Any]) -> bool:
    keys = {str(k).lower() for k in obj}
    return bool(keys & {"start_time", "response_code", "response_flags", "upstream_host"}) and bool(
        keys & {"method", "path", "protocol", "authority", "user_agent", "x_forwarded_for"}
    )


def parse_envoy_json(obj: dict[str, Any], *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    if not isinstance(obj, dict) or not is_envoy_json(obj):
        return None
    uri = str(_pick(obj, "path", "original_path", "x_envoy_original_path", "url") or "/")
    xff = str(_pick(obj, "x_forwarded_for", "downstream_remote_address", "downstream_direct_remote_address") or "")
    return _entry(
        ts=_parse_cf_time(_pick(obj, "start_time", "timestamp", "time")),
        raw_ip=_first_xff(xff),
        method=str(_pick(obj, "method", "request_method") or "GET").upper(),
        uri=uri,
        status=_to_int(_pick(obj, "response_code", "status")),
        bytes_sent=_to_int(_pick(obj, "bytes_sent", "response_bytes")),
        ua=_clean(_pick(obj, "user_agent", "user-agent")),
        referer=_clean(_pick(obj, "referer", "referrer")),
        host=_clean(_pick(obj, "authority", "host", ":authority")),
        source_file=source_file,
        line_number=line_number,
        log_format="envoy",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# Fastly JSON
# --------------------------------------------------------------------------


def is_fastly_json(obj: dict[str, Any]) -> bool:
    keys = {str(k).lower() for k in obj}
    if any(k.startswith("fastly") for k in keys):
        return True
    has_client = bool(keys & {"client_ip", "clientip", "client.ip"})
    has_req = bool(keys & {"request_method", "req_method", "method", "request"})
    has_target = bool(keys & {"url", "request_url", "uri", "request_uri", "path", "req_url"})
    has_status = bool(keys & {"response_status", "status", "resp_status", "response_code"})
    return has_client and has_req and has_target and has_status


def parse_fastly_json(obj: dict[str, Any], *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    if not isinstance(obj, dict) or not is_fastly_json(obj):
        return None
    uri = str(_pick(obj, "url", "request_url", "req_url", "uri", "request_uri", "path") or "/")
    method = str(_pick(obj, "request_method", "req_method", "method") or "GET").upper()
    return _entry(
        ts=_parse_cf_time(_pick(obj, "timestamp", "time", "time_start", "request_time", "start_time")),
        raw_ip=_strip_port(str(_pick(obj, "client_ip", "clientIP", "client.ip") or "")),
        method=method,
        uri=uri,
        status=_to_int(_pick(obj, "response_status", "resp_status", "status", "response_code")),
        bytes_sent=_to_int(_pick(obj, "response_body_size", "response_bytes", "bytes", "resp_body_size", "response_size")),
        ua=_clean(_pick(obj, "user_agent", "request_user_agent", "ua", "req_header_user_agent")),
        referer=_clean(_pick(obj, "request_referer", "referer", "referrer")),
        host=_clean(_pick(obj, "host", "request_host", "http_host")),
        source_file=source_file,
        line_number=line_number,
        log_format="fastly",
        privacy=privacy,
    )


# --------------------------------------------------------------------------
# Akamai DataStream JSON
# --------------------------------------------------------------------------


def is_akamai_json(obj: dict[str, Any]) -> bool:
    keys = {str(k).lower() for k in obj}
    return "cliip" in keys or {"reqpath", "reqmethod"} <= keys


def parse_akamai_json(obj: dict[str, Any], *, source_file: str, line_number: int, privacy: IPPrivacy) -> LogEntry | None:
    if not isinstance(obj, dict) or not is_akamai_json(obj):
        return None
    path = str(_pick(obj, "reqPath", "path") or "/")
    return _entry(
        ts=_parse_cf_time(_pick(obj, "reqTimeSec", "reqEndTimeMSec", "timestamp")),
        raw_ip=_strip_port(str(_pick(obj, "cliIP", "client_ip") or "")),
        method=str(_pick(obj, "reqMethod", "method") or "GET").upper(),
        uri=path,
        query=_clean(_pick(obj, "queryStr", "query")),
        status=_to_int(_pick(obj, "statusCode", "status")),
        bytes_sent=_to_int(_pick(obj, "bytes", "totalBytes", "rspContentLen")),
        ua=_clean(_pick(obj, "UA", "userAgent", "user_agent")),
        referer=_clean(_pick(obj, "referer")),
        host=_clean(_pick(obj, "reqHost", "host")),
        source_file=source_file,
        line_number=line_number,
        log_format="akamai",
        privacy=privacy,
    )


def classify_json_object(obj: Any) -> str | None:
    """Return the JSON log format name for an object, or None if unrecognized."""
    if not isinstance(obj, dict):
        return None
    keys = set(obj)
    if keys & {"ClientIP", "ClientRequestURI", "ClientRequestPath", "EdgeResponseStatus", "EdgeStartTimestamp", "BotScore"}:
        return "cloudflare"
    if is_akamai_json(obj):
        return "akamai"
    if is_envoy_json(obj):
        return "envoy"
    if is_fastly_json(obj):
        return "fastly"
    if keys & {"client_ip", "uri", "path", "user_agent", "method", "status", "timestamp", "host"}:
        return "cloudflare"
    return None
