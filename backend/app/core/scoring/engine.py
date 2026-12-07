from __future__ import annotations

from app.core.detection.base import DetectionRule, normalize_for_inspection
from app.schemas.security import MatchedRule, ThreatCategory


def score_text(text: str, rules: list[DetectionRule]) -> tuple[int, list[MatchedRule], list[ThreatCategory]]:
    """
    Evaluate all detection rules against deterministically normalized text.

    Scoring formula:
    - Input is normalized for inspection (handling U+200B, U+FEFF, U+00A0, NFKC)
      while callers retain original_text separately.
    - Each rule is evaluated at most once (deduplicated by rule_id) to prevent
      duplicate score inflation.
    - Matched rule weights are summed and clamped to [0, 100].
    """
    normalized = normalize_for_inspection(text)
    matched_by_id: dict[str, MatchedRule] = {}
    for rule in rules:
        if rule.rule_id in matched_by_id:
            continue
        match = rule.evaluate(normalized)
        if match is not None:
            matched_by_id[rule.rule_id] = match

    matched_rules = list(matched_by_id.values())
    raw_score = sum(rule.weight for rule in matched_rules)
    clamped_score = max(0, min(100, raw_score))

    categories: list[ThreatCategory] = []
    for rule in matched_rules:
        if rule.category not in categories:
            categories.append(rule.category)

    return clamped_score, matched_rules, categories
