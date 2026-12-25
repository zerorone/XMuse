"""Egress secret redaction delegating to Hermes `agent.redact.redact_for_egress` when available."""

from __future__ import annotations

import re

_FALLBACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,})\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)([?&](?:api_?key|token|access_token|secret|password|sig|signature)=)[^&\s]+"),
    re.compile(
        r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|api_?key|token)\s*[:=][ \t]*[\"']?)[^\s,;\"']+"
    ),
    re.compile(r"(https?://[^/\s:@]+:)[^/\s@]+(@)"),
    re.compile(
        r"(?i)\b(?:ss|ssr|vmess|vless|trojan|hysteria2?|tuic|wireguard)://[A-Za-z0-9@._%+:=-]{3,}"
    ),
    re.compile(r"(?i)\b(TELEGRAM_PROXY\s*[:=][ \t]*[\"']?)[^\s\"']+"),
    re.compile(r"\b(?:bot)?\d{8,12}:[A-Za-z0-9_-]{30,}"),
)


def _fallback_redact(text: str, *, urls: bool = True) -> str:
    scrubbed = text
    for idx, pattern in enumerate(_FALLBACK_PATTERNS):
        if idx == 4 and not urls:
            continue
        if idx == 6:
            scrubbed = pattern.sub(r"\1[REDACTED]\2", scrubbed)
        elif pattern.groups == 1:
            scrubbed = pattern.sub(r"\1[REDACTED]", scrubbed)
        else:
            scrubbed = pattern.sub("[REDACTED]", scrubbed)
    return scrubbed


def redact_for_egress(text: str, *, urls: bool = True) -> str:
    """Scrub secrets before any text leaves Hermes toward GBrain HTTP."""
    if not text:
        return ""
    try:
        from agent.redact import redact_for_egress as hermes_redact

        scrubbed = hermes_redact(text, urls=urls)
    except Exception:
        scrubbed = text
    return _fallback_redact(scrubbed, urls=urls)
