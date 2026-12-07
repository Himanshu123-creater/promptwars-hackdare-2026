from __future__ import annotations

from app.schemas.security import (
    Decision,
    MatchedRule,
    ScanType,
    SecuritySettings,
    Severity,
    ThreatCategory,
)


def evaluate_policy(
    *,
    scan_type: ScanType,
    risk_score: int,
    matched_rules: list[MatchedRule],
    categories: list[ThreatCategory],
    settings: SecuritySettings,
    redactions_applied: list[str],
) -> tuple[Decision, str, str]:
    """
    Determine ALLOW, SANITIZE, or BLOCK based on risk score, matched rules, and policy settings.

    Returns (decision, explanation, recommended_action).
    """
    has_critical = any(rule.severity == Severity.CRITICAL for rule in matched_rules)
    has_sensitive = ThreatCategory.SENSITIVE_DATA in categories

    if risk_score >= settings.block_threshold or (settings.block_on_critical and has_critical):
        reason_parts = []
        if risk_score >= settings.block_threshold:
            reason_parts.append(
                f"Risk score ({risk_score}/100) meets or exceeds block threshold ({settings.block_threshold})"
            )
        if settings.block_on_critical and has_critical:
            reason_parts.append("one or more CRITICAL severity security rules matched")
        category_list = ", ".join(c.value for c in categories) if categories else "POLICY_VIOLATION"
        explanation = (
            f"Blocked {scan_type.value.lower()} because {' and '.join(reason_parts)}. "
            f"Detected categories: {category_list}."
        )
        recommended_action = (
            "Reject this request and do not forward it to the LLM."
            if scan_type == ScanType.INPUT
            else "Suppress this model output and return a safe fallback response."
        )
        return Decision.BLOCK, explanation, recommended_action

    if (has_sensitive and settings.auto_sanitize_sensitive_data) or (
        risk_score >= settings.sanitize_threshold and matched_rules
    ):
        redaction_summary = (
            f" Masked sensitive items: {', '.join(redactions_applied)}."
            if redactions_applied
            else ""
        )
        explanation = (
            f"Sanitized {scan_type.value.lower()} (risk score {risk_score}/100, "
            f"below block threshold {settings.block_threshold}).{redaction_summary}"
        )
        recommended_action = (
            "Forward only the sanitized text to the LLM and review matched rules."
            if scan_type == ScanType.INPUT
            else "Return the sanitized output to the user with sensitive values masked."
        )
        return Decision.SANITIZE, explanation, recommended_action

    explanation = (
        f"Allowed {scan_type.value.lower()}: no policy-violating threats detected "
        f"(risk score {risk_score}/100)."
    )
    recommended_action = (
        "Safe to forward to the LLM application."
        if scan_type == ScanType.INPUT
        else "Safe to return to the end user."
    )
    return Decision.ALLOW, explanation, recommended_action
