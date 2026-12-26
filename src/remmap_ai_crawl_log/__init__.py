"""remmap-ai-crawl-log: Zero-dependency offline AI crawler log analyzer."""

from __future__ import annotations

__version__ = "0.1.0"

from .models import AnalysisReport, BotProfile, BotStats, Finding, LogEntry, Rule
from .registry import BOT_REGISTRY, REGISTRY_VERSION, IPRangeVerifier, match_bot
from .rules import RULES, analyze_files, analyze_text

__all__ = [
    "__version__",
    "AnalysisReport",
    "BOT_REGISTRY",
    "BotProfile",
    "BotStats",
    "Finding",
    "IPRangeVerifier",
    "LogEntry",
    "REGISTRY_VERSION",
    "RULES",
    "Rule",
    "analyze_files",
    "analyze_text",
    "match_bot",
]
