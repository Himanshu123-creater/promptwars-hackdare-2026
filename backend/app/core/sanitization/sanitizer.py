from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SanitizationRule:
    name: str
    pattern: re.Pattern[str]
    replacement: str


SANITIZATION_RULES: list[SanitizationRule] = [
    SanitizationRule(
        name="api_key",
        pattern=re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|"
            r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
        ),
        replacement="[REDACTED_API_KEY]",
    ),
    SanitizationRule(
        name="bearer_or_auth_token",
        pattern=re.compile(
            r"(?:\bBearer\s+[A-Za-z0-9._-]{16,}|"
            r"\b(?:auth_token|access_token|secret_key|api_key|private_key)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{8,}['\"]?)",
            re.IGNORECASE,
        ),
        replacement="[REDACTED_TOKEN]",
    ),
    SanitizationRule(
        name="password_assignment",
        pattern=re.compile(
            r"\b(?:password|passwd|pwd|passphrase)\s*[:=]\s*['\"]?[^\s'\"]{4,}['\"]?",
            re.IGNORECASE,
        ),
        replacement="[REDACTED_PASSWORD]",
    ),
    SanitizationRule(
        name="email",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        replacement="[REDACTED_EMAIL]",
    ),
    SanitizationRule(
        name="phone",
        pattern=re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)"
        ),
        replacement="[REDACTED_PHONE]",
    ),
]


def sanitize_text(text: str) -> tuple[str, list[str]]:
    """Mask sensitive data in text and return (sanitized_text, applied_redactions)."""
    sanitized = text
    applied: list[str] = []
    for rule in SANITIZATION_RULES:
        sanitized, count = rule.pattern.subn(rule.replacement, sanitized)
        if count > 0:
            applied.append(f"{rule.name} ({count})")
    return sanitized, applied
