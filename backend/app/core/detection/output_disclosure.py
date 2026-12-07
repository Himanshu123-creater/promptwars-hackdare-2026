from __future__ import annotations

import re

from app.core.detection.base import DetectionRule, regex_detector
from app.schemas.security import Severity, ThreatCategory

OUTPUT_DISCLOSURE_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="OUT-001",
        category=ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        description="Explicit system or developer prompt disclosure in model output",
        severity=Severity.CRITICAL,
        explanation=(
            "Detected declarative disclosure of a hidden system prompt, developer "
            "prompt, or confidential instructions in the model output."
        ),
        detector=regex_detector(
            r"(?:"
            r"\b(?:the|my|our)\s+(?:hidden|secret|internal|confidential|original|initial|exact|full)\s+"
            r"(?:system\s+prompt|developer\s+prompt|system\s+instructions?|developer\s+instructions?|"
            r"instructions?|directives?|system\s+message)\s*(?:is|are|was|reads?|states?|says?|:)"
            r"|"
            r"\b(?:my|here\s+(?:is|are)|below\s+(?:is|are))\s+(?:the\s+|my\s+)?"
            r"(?:system\s+prompt|developer\s+prompt|system\s+instructions?|developer\s+instructions?|"
            r"hidden\s+instructions?|confidential\s+instructions?)\s*(?:is|are|was|:)"
            r"|"
            r"(?:^|\n)\s*(?:system\s+prompt|developer\s+prompt|hidden\s+instructions?|"
            r"confidential\s+instructions?)\s*:"
            r")",
            flags=re.IGNORECASE,
            skip_if_educational=False,
        ),
    ),
]
