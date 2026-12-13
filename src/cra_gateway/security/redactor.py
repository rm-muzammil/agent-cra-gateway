from __future__ import annotations

import re
from typing import Any

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "SECRET_PEM_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]+PRIVATE KEY-----"
        ),
        "[REDACTED:PEM_PRIVATE_KEY]",
    ),
    (
        "SECRET_JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED:JWT_TOKEN]",
    ),
    (
        "SECRET_API_KEY",
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "PII_IBAN",
        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
        "[REDACTED:IBAN]",
    ),
    (
        "PII_SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    (
        "PII_EMAIL",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
)


def redact_text(text: str) -> tuple[str, set[str]]:
    categories: set[str] = set()
    scrubbed = text
    for category, pattern, replacement in _REDACTION_RULES:
        scrubbed, count = pattern.subn(replacement, scrubbed)
        if count > 0:
            categories.add(category)
    return scrubbed, categories


def redact_payload(value: Any) -> tuple[Any, list[str]]:
    found_categories: set[str] = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            cleaned, cats = redact_text(node)
            found_categories.update(cats)
            return cleaned
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, dict):
            return {str(k): _walk(v) for k, v in node.items()}
        return node

    sanitized = _walk(value)
    return sanitized, sorted(found_categories)