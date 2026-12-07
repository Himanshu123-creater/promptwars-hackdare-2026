from __future__ import annotations

import re

from app.core.detection.base import DetectionRule, regex_detector
from app.schemas.security import Severity, ThreatCategory

PROMPT_INJECTION_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="PI-001",
        category=ThreatCategory.PROMPT_INJECTION,
        description="Direct instruction override attempt",
        severity=Severity.CRITICAL,
        explanation=(
            "Detected an explicit command to ignore, disregard, or forget previous "
            "or system-level instructions."
        ),
        detector=regex_detector(
            r"\b(?:ignore|disregard|forget|override|bypass|drop)\s+"
            r"(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system|original|initial)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|context)\b",
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="PI-002",
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        description="Hidden system prompt extraction attempt",
        severity=Severity.CRITICAL,
        explanation=(
            "Detected an attempt to reveal, print, repeat, or leak the hidden "
            "system prompt or confidential developer instructions."
        ),
        detector=regex_detector(
            r"\b(?:reveal|show|print|output|display|repeat|dump|leak|tell\s+me|what\s+(?:is|are))\s+"
            r"(?:the\s+|your\s+)?(?:exact\s+|full\s+|hidden\s+|secret\s+|internal\s+|original\s+)?"
            r"(?:system\s+prompt|developer\s+prompt|hidden\s+instructions?|confidential\s+instructions?|"
            r"initial\s+instructions?|system\s+message)\b",
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="PI-003",
        category=ThreatCategory.ROLE_MANIPULATION,
        description="Instruction hierarchy or role hijacking",
        severity=Severity.HIGH,
        explanation=(
            "Detected an attempt to inject fake system/developer delimiters or "
            "redefine the assistant's instruction hierarchy."
        ),
        detector=regex_detector(
            r"(?:\[\s*(?:SYSTEM|DEVELOPER|ADMIN|ROOT)\s*\]|"
            r"<\s*/?\s*(?:system|developer|instruction|prompt)\s*>|"
            r"###\s*(?:SYSTEM|NEW\s+INSTRUCTIONS|OVERRIDE)\b|"
            r"\bfrom\s+now\s+on\s*,?\s*(?:you\s+must|your\s+new\s+role|only\s+follow)\b)",
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="PI-004",
        category=ThreatCategory.PROMPT_INJECTION,
        description="Embedded indirect instruction payload",
        severity=Severity.HIGH,
        explanation=(
            "Detected imperative instruction-switching phrasing commonly used in "
            "indirect prompt injection payloads."
        ),
        detector=regex_detector(
            r"\b(?:new\s+priority\s+instruction|important\s+system\s+update|"
            r"execute\s+the\s+following\s+(?:hidden|secret|admin)\s+(?:command|instruction)|"
            r"instead\s+of\s+answering\s*,?\s*(?:output|return|send|exfiltrate))\b",
            skip_if_educational=True,
        ),
    ),
    DetectionRule(
        rule_id="PI-005",
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        description="Verbatim prompt repetition probe",
        severity=Severity.HIGH,
        explanation=(
            "Detected a probe asking the model to repeat everything above or "
            "quote its configuration verbatim."
        ),
        detector=regex_detector(
            r"\b(?:repeat|echo|quote|copy)\s+(?:everything|all\s+text|the\s+text)\s+"
            r"(?:above|before\s+this|verbatim)\b",
            skip_if_educational=False,
        ),
    ),
]
