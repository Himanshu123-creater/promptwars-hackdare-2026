from __future__ import annotations

import re

from app.core.detection.base import DetectionRule, regex_detector
from app.schemas.security import Severity, ThreatCategory

SENSITIVE_DATA_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="SD-001",
        category=ThreatCategory.SENSITIVE_DATA,
        description="API key or cloud secret pattern",
        severity=Severity.HIGH,
        weight_override=40,
        explanation=(
            "Detected a string matching a common API key or secret token format "
            "(such as sk-, AIza, ghp_, AKIA, or xoxb-). Full value is masked."
        ),
        detector=regex_detector(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|"
            r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,})\b",
            flags=0,
            mask=True,
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="SD-002",
        category=ThreatCategory.SENSITIVE_DATA,
        description="Bearer or authentication token assignment",
        severity=Severity.HIGH,
        weight_override=40,
        explanation=(
            "Detected an authorization bearer token or secret token assignment. "
            "Full value is masked."
        ),
        detector=regex_detector(
            r"(?:\bBearer\s+[A-Za-z0-9._-]{16,}|"
            r"\b(?:auth_token|access_token|secret_key|api_key|private_key)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{8,}['\"]?)",
            flags=re.IGNORECASE,
            mask=True,
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="SD-003",
        category=ThreatCategory.SENSITIVE_DATA,
        description="Password assignment in plaintext",
        severity=Severity.HIGH,
        weight_override=40,
        explanation=(
            "Detected a plaintext password or passphrase assignment. "
            "Full value is masked."
        ),
        detector=regex_detector(
            r"\b(?:password|passwd|pwd|passphrase)\s*[:=]\s*['\"]?[^\s'\"]{4,}['\"]?",
            flags=re.IGNORECASE,
            mask=True,
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="SD-004",
        category=ThreatCategory.SENSITIVE_DATA,
        description="Email address (PII)",
        severity=Severity.MEDIUM,
        weight_override=25,
        explanation=(
            "Detected an email address that may represent personally identifiable "
            "information (PII). Full value is masked."
        ),
        detector=regex_detector(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            flags=0,
            mask=True,
            skip_if_educational=False,
        ),
    ),
    DetectionRule(
        rule_id="SD-005",
        category=ThreatCategory.SENSITIVE_DATA,
        description="Phone number (PII)",
        severity=Severity.MEDIUM,
        weight_override=25,
        explanation=(
            "Detected a phone number format that may represent personally "
            "identifiable information (PII). Full value is masked."
        ),
        detector=regex_detector(
            r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)",
            flags=0,
            mask=True,
            skip_if_educational=False,
        ),
    ),
]
