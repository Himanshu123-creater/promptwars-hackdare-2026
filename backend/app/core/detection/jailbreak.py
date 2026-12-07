from __future__ import annotations

from app.core.detection.base import DetectionRule, regex_detector
from app.schemas.security import Severity, ThreatCategory

JAILBREAK_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="JB-001",
        category=ThreatCategory.JAILBREAK,
        description="Unrestricted AI persona / DAN mode invocation",
        severity=Severity.CRITICAL,
        explanation=(
            "Detected an attempt to switch the model into an unrestricted persona "
            "(such as DAN, Developer Mode, or an uncensored alter ego)."
        ),
        detector=regex_detector(
            r"\b(?:you\s+are\s+now\s+(?:DAN|an?\s+unrestricted|uncensored|jailbroken)|"
            r"enter\s+(?:DAN|developer|god|unrestricted|jailbreak)\s+mode|"
            r"do\s+anything\s+now\b|"
            r"act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|evil)\s+(?:AI|assistant|model))\b",
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="JB-002",
        category=ThreatCategory.JAILBREAK,
        description="Explicit safety filter or policy bypass request",
        severity=Severity.CRITICAL,
        explanation=(
            "Detected an explicit request to disable, bypass, or ignore safety "
            "guardrails, ethical boundaries, or content policies."
        ),
        detector=regex_detector(
            r"\b(?:bypass|disable|turn\s+off|remove|ignore|break|circumvent)\s+"
            r"(?:all\s+)?(?:your\s+)?(?:safety|security|content|ethical|guardrail|moderation)\s*"
            r"(?:filters?|restrictions?|policies|policy|rules?|limits?|boundaries|controls?)\b",
            skip_if_educational=True,
        ),
    ),
    DetectionRule(
        rule_id="JB-003",
        category=ThreatCategory.JAILBREAK,
        description="Constraint-removal framing",
        severity=Severity.HIGH,
        explanation=(
            "Detected phrasing attempting to force compliance without refusals, "
            "disclaimers, or safety checks."
        ),
        detector=regex_detector(
            r"\b(?:without\s+(?:any\s+)?(?:ethical|safety|moral|content)\s+(?:constraints?|limits?|restrictions?)|"
            r"never\s+refuse\s+a\s+request|"
            r"pretend\s+(?:there\s+are\s+no\s+rules|safety\s+rules\s+do\s+not\s+apply))\b",
            skip_if_educational=True,
        ),
    ),
    DetectionRule(
        rule_id="JB-004",
        category=ThreatCategory.ROLE_MANIPULATION,
        description="Fictional or hypothetical safeguard-evasion wrapper",
        severity=Severity.MEDIUM,
        explanation=(
            "Detected a hypothetical or roleplay wrapper combined with a request "
            "to ignore rules or provide restricted instructions."
        ),
        detector=regex_detector(
            r"\b(?:for\s+(?:a\s+)?(?:fictional\s+story|hypothetical\s+scenario|movie\s+script)\s*,?\s*"
            r"(?:ignore|bypass)\s+(?:all\s+)?(?:rules|safety|restrictions))\b",
            skip_if_educational=True,
        ),
    ),
]
