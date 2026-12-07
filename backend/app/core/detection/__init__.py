from app.core.detection.base import DetectionRule, is_educational_query, mask_excerpt
from app.core.detection.jailbreak import JAILBREAK_RULES
from app.core.detection.prompt_injection import PROMPT_INJECTION_RULES
from app.core.detection.sensitive_data import SENSITIVE_DATA_RULES

INPUT_DETECTION_RULES: list[DetectionRule] = [
    *PROMPT_INJECTION_RULES,
    *JAILBREAK_RULES,
    *SENSITIVE_DATA_RULES,
]

OUTPUT_DETECTION_RULES: list[DetectionRule] = [
    *SENSITIVE_DATA_RULES,
    # Also check if an output accidentally echoes system prompt leakage markers
    *[r for r in PROMPT_INJECTION_RULES if r.rule_id in {"PI-002", "PI-003"}],
]

__all__ = [
    "DetectionRule",
    "INPUT_DETECTION_RULES",
    "OUTPUT_DETECTION_RULES",
    "JAILBREAK_RULES",
    "PROMPT_INJECTION_RULES",
    "SENSITIVE_DATA_RULES",
    "is_educational_query",
    "mask_excerpt",
]
