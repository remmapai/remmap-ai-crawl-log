"""Request-path decoding and normalization used before security checks.

Attackers hide probes such as `/.env` behind percent-encoding (`/%2eenv`),
double-encoding (`/%252eenv`), mixed separators (`/..%2f..` or `..\\`),
and dot segments (`/public/../.env`). Checks therefore run on a bounded,
iteratively decoded and normalized view of the path while the raw path is
kept for reporting.
"""

from __future__ import annotations

import posixpath
import re
from urllib.parse import unquote

MAX_DECODE_ROUNDS = 5

_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def iterative_unquote(value: str, max_rounds: int = MAX_DECODE_ROUNDS) -> tuple[str, int]:
    """Percent-decode repeatedly (bounded) until the value stops changing.

    Returns the decoded value and the number of decoding rounds applied.
    """
    cur = value or ""
    rounds = 0
    for _ in range(max_rounds):
        if not _PCT_RE.search(cur):
            break
        nxt = unquote(cur, encoding="utf-8", errors="replace")
        if nxt == cur:
            break
        cur = nxt
        rounds += 1
    return cur, rounds


def _strip_params(path: str) -> str:
    # Drop matrix/path parameters (";jsessionid=...") per segment.
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/"))


def decode_path(path: str) -> tuple[str, int]:
    """Return (decoded path with forward slashes, decode rounds)."""
    decoded, rounds = iterative_unquote(path or "/")
    decoded = decoded.replace("\\", "/").replace("\x00", "")
    decoded = _strip_params(decoded)
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    return decoded, rounds


def normalize_path(path: str) -> str:
    """Decode, then resolve '.' and '..' segments and collapse slashes."""
    decoded, _ = decode_path(path)
    trailing = decoded.endswith("/") and decoded != "/"
    norm = posixpath.normpath(decoded)
    if not norm.startswith("/"):
        norm = "/" + norm
    # posixpath.normpath keeps a leading '//' (POSIX implementation-defined)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if trailing and not norm.endswith("/"):
        norm += "/"
    return norm


def has_dotdot_segment(path: str) -> bool:
    decoded, _ = decode_path(path)
    return any(seg == ".." for seg in decoded.split("/"))


def traversal_reasons(path: str) -> list[str]:
    """Describe traversal / evasion indicators present in a raw request path."""
    reasons: list[str] = []
    raw = path or ""
    decoded, rounds = decode_path(raw)
    if has_dotdot_segment(raw):
        reasons.append("dot-dot segment")
    if rounds >= 2:
        reasons.append("double percent-encoding")
    elif rounds == 1 and _PCT_RE.search(raw) and re.search(r"(?i)%2e|%2f|%5c|%00", raw):
        reasons.append("percent-encoded path characters")
    if "\\" in decoded or re.search(r"(?i)%5c", raw):
        reasons.append("backslash separator")
    if "\x00" in decoded or re.search(r"(?i)%00", raw):
        reasons.append("NUL byte")
    if re.search(r"(?i)%c0%ae|%c1%9c|%e0%80%ae", raw):
        reasons.append("overlong UTF-8 encoding")
    # Overlong UTF-8 for '.' and '/' survives unquote as replacement chars; check raw.
    return reasons
