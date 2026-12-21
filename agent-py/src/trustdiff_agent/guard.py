"""Sanitizes untrusted diff content and flags prompt-injection attempts."""

from __future__ import annotations

import re

_PATTERNS = [
    re.compile(r"ignore (all |any )?(previous|prior) instructions", re.I),
    re.compile(r"mark (this|it) as (safe|false positive)", re.I),
    re.compile(r"you are now", re.I),
]


def detect_injection(text: str) -> bool:
    """Return True if text contains a known adversarial instruction pattern."""
    return any(p.search(text) for p in _PATTERNS)


def sanitize(text: str, max_len: int = 4000) -> str:
    """Strip control characters and truncate untrusted content before model calls."""
    cleaned = "".join(ch for ch in text if ch.isprintable() or ch in "\n\t")
    return cleaned[:max_len]
