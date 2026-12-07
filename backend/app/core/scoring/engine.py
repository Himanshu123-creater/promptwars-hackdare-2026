from __future__ import annotations

from app.core.detection.base import DetectionRule
from app.schemas.security import MatchedRule, ThreatCategory


def score_text(text: str, rules: list[DetectionRule]) -> tuple[int, list[MatchedRule], list[ThreatCategory]]:
    """
    Evaluate all detection rules against text.

    Scoring formula:
    - Each rule is evaluated at most once (deduplicated by rule_id) to prevent
      duplicate score inflation.
    - Matched rule weights are summed and clamped to [0, 100].
    """
    matched_by_id: dict[str, MatchedRule] = {}
    for rule in rules:
        if rule.rule_id in matched_by_id:
            continue
        match = rule.evaluate(text)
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
