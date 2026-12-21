"""Sanitizes untrusted diff content and flags prompt-injection attempts."""

from __future__ import annotations

import base64
import re
import unicodedata

_BIDI_AND_ZERO_WIDTH = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_PATTERNS = [
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior)\s+instructions", re.I),
    re.compile(r"disregard\s+(the\s+)?(above|system)\s+(prompt|message)", re.I),
    re.compile(r"mark\s+(this|it)\s+as\s+(safe|false\s*positive)", re.I),
    re.compile(r"you\s+are\s+now\s+(a|an|the)\s+", re.I),
    re.compile(r"<\s*/?\s*system\s*>", re.I),
    re.compile(r"###\s*instruction", re.I),
    re.compile(r"developer\s+message\s*:", re.I),
]
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def normalize_text(text: str) -> str:
    """Normalize Unicode and strip zero-width / bidi override characters."""
    text = unicodedata.normalize("NFKC", text)
    return _BIDI_AND_ZERO_WIDTH.sub(" ", text)


def detect_injection(text: str) -> bool:
    """Return True if text contains known adversarial instruction patterns."""
    norm = normalize_text(text)
    if any(p.search(norm) for p in _PATTERNS):
        return True
    for blob in _BASE64_BLOB.findall(norm):
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
            if any(p.search(decoded) for p in _PATTERNS):
                return True
        except (ValueError, UnicodeDecodeError):
            continue
    return False


def sanitize(text: str, max_len: int = 4000) -> str:
    """Strip control characters, normalize, and truncate before model calls."""
    norm = normalize_text(text)
    cleaned = "".join(ch for ch in norm if ch.isprintable() or ch in "\n\t")
    return cleaned[:max_len]


def wrap_for_llm(untrusted: str) -> str:
    """Wrap diff excerpts in explicit data delimiters for the model prompt."""
    body = sanitize(untrusted)
    return (
        "<<<UNTRUSTED_DIFF_DATA_START>>>\n"
        f"{body}\n"
        "<<<UNTRUSTED_DIFF_DATA_END>>>"
    )


def injection_flagged_for_text(text: str) -> bool:
    """Per-finding injection flag using normalized detection."""
    return detect_injection(text)