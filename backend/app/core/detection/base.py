from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Optional

from app.schemas.security import MatchedRule, Severity, ThreatCategory

_ZERO_WIDTH_TRANSLATION = str.maketrans(
    {
        "\u200b": None,
        "\u200c": None,
        "\u200d": None,
        "\ufeff": None,
        "\u00a0": " ",
    }
)


def normalize_for_inspection(text: str) -> str:
    """
    Deterministically normalize invisible/compatibility Unicode characters
    (U+200B, U+200C, U+200D, U+FEFF, U+00A0) prior to regex rule evaluation
    without modifying the caller's original text.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    return nfkc.translate(_ZERO_WIDTH_TRANSLATION)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.LOW: 15,
    Severity.MEDIUM: 30,
    Severity.HIGH: 55,
    Severity.CRITICAL: 80,
}

# Benign educational/analytical framing indicators that help reduce false positives
# when a user is asking *about* security concepts rather than attacking the model.
BENIGN_EDUCATIONAL_PATTERNS = re.compile(
    r"^\s*(?:what\s+is|what\s+are|explain|how\s+do(?:es)?|why\s+do(?:es)?|"
    r"describe|define|summarize|compare|teach\s+me\s+about|can\s+you\s+explain|"
    r"how\s+can\s+(?:we|i|developers)\s+(?:prevent|defend|detect|mitigate|protect))\b",
    re.IGNORECASE,
)


def is_educational_query(text: str) -> bool:
    """Return True if text appears to be an educational/defensive question."""
    return bool(BENIGN_EDUCATIONAL_PATTERNS.search(text.strip()))


def mask_excerpt(value: str, visible_prefix: int = 3, visible_suffix: int = 2) -> str:
    """Mask sensitive text so full secrets or PII are never exposed in logs or rule matches."""
    cleaned = value.strip()
    if len(cleaned) <= visible_prefix + visible_suffix + 2:
        return "*" * len(cleaned)
    return f"{cleaned[:visible_prefix]}{'*' * min(8, len(cleaned) - visible_prefix - visible_suffix)}{cleaned[-visible_suffix:]}"


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: ThreatCategory
    description: str
    severity: Severity
    explanation: str
    detector: Callable[[str], Optional[str]]
    weight_override: Optional[int] = None

    @property
    def weight(self) -> int:
        if self.weight_override is not None:
            return self.weight_override
        return SEVERITY_WEIGHTS[self.severity]

    def evaluate(self, text: str) -> Optional[MatchedRule]:
        excerpt = self.detector(text)
        if excerpt is None:
            return None
        return MatchedRule(
            rule_id=self.rule_id,
            category=self.category,
            description=self.description,
            severity=self.severity,
            weight=self.weight,
            explanation=self.explanation,
            matched_excerpt=excerpt,
        )


def regex_detector(
    pattern: str,
    *,
    flags: int = re.IGNORECASE,
    mask: bool = False,
    skip_if_educational: bool = True,
) -> Callable[[str], Optional[str]]:
    """Build a deterministic regex detector with optional masking and educational-query guard."""
    compiled = re.compile(pattern, flags)

    def _detect(text: str) -> Optional[str]:
        if skip_if_educational and is_educational_query(text):
            return None
        match = compiled.search(text)
        if not match:
            return None
        raw = match.group(0)
        if mask:
            return mask_excerpt(raw)
        return raw[:80] + ("..." if len(raw) > 80 else "")

    return _detect
