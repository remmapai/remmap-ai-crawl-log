"""Baseline generation and suppression for CI drift gating."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import __version__
from .models import Finding


def finding_fingerprint(finding: Finding) -> str:
    """Stable fingerprint independent of exact request counts or line numbers."""
    norm_target = finding.target.replace("\\", "/")
    raw = f"{finding.rule_id}|{finding.bot}|{norm_target}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    entries = []
    seen: set[str] = set()
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "bot": f.bot,
                "target": f.target.replace("\\", "/"),
                "severity": f.severity,
                "message": f.message,
            }
        )
    payload = {
        "tool": "remmap-ai-crawl-log",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: str | Path) -> set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"Invalid baseline format in {path}")
    return {
        str(e["fingerprint"])
        for e in data["entries"]
        if isinstance(e, dict) and "fingerprint" in e
    }


def filter_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fps:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed
