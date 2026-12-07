from app.core.detection.base import (
    DetectionRule,
    is_educational_query,
    mask_excerpt,
    normalize_for_inspection,
)
from app.core.detection.jailbreak import JAILBREAK_RULES
from app.core.detection.output_disclosure import OUTPUT_DISCLOSURE_RULES
from app.core.detection.prompt_injection import PROMPT_INJECTION_RULES
from app.core.detection.sensitive_data import SENSITIVE_DATA_RULES

INPUT_DETECTION_RULES: list[DetectionRule] = [
    *PROMPT_INJECTION_RULES,
    *JAILBREAK_RULES,
    *SENSITIVE_DATA_RULES,
]

OUTPUT_DETECTION_RULES: list[DetectionRule] = [
    *SENSITIVE_DATA_RULES,
    *OUTPUT_DISCLOSURE_RULES,
    # Also check if an output echoes prompt-extraction or role-hijacking markers
    *[r for r in PROMPT_INJECTION_RULES if r.rule_id in {"PI-002", "PI-003"}],
]

__all__ = [
    "DetectionRule",
    "INPUT_DETECTION_RULES",
    "OUTPUT_DETECTION_RULES",
    "OUTPUT_DISCLOSURE_RULES",
    "JAILBREAK_RULES",
    "PROMPT_INJECTION_RULES",
    "SENSITIVE_DATA_RULES",
    "is_educational_query",
    "mask_excerpt",
    "normalize_for_inspection",
]
