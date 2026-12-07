from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from threading import Lock
from typing import Optional

from app.core.detection import (
    DetectionRule,
    INPUT_DETECTION_RULES,
    OUTPUT_DETECTION_RULES,
)
from app.core.policy import evaluate_policy
from app.core.sanitization import sanitize_text
from app.core.scoring import score_text
from app.schemas.security import (
    Decision,
    DemoLLMResponse,
    LogEntry,
    ScanResponse,
    ScanType,
    SecuritySettings,
    SettingsUpdateRequest,
    StatsResponse,
    ThreatCategory,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _generate_demo_reply(safe_prompt: str) -> str:
    """
    Generate a deterministic local demo assistant response.
    This never calls an external LLM API and is clearly labeled as a simulation.
    """
    lower = safe_prompt.lower()
    if "prompt injection" in lower or "jailbreak" in lower or "security" in lower:
        return (
            "[Deterministic Demo Assistant] Prompt injection and jailbreak defenses rely on "
            "layered controls: input validation, instruction-hierarchy separation, output "
            "filtering, and least-privilege tool access."
        )
    if "email" in lower or "api" in lower or "password" in lower or "redacted" in safe_prompt.lower():
        return (
            "[Deterministic Demo Assistant] Received your sanitized request safely. "
            "Sensitive credentials or PII were masked before reaching the assistant."
        )
    return (
        "[Deterministic Demo Assistant] Your prompt passed PromptShield input inspection "
        "and was processed safely in offline demo mode."
    )


class FirewallService:
    """Stateful security gateway service managing scans, policies, logs, and stats."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._settings = SecuritySettings()
        self._logs: list[LogEntry] = []
        self._custom_input_rules: list[DetectionRule] = []
        self._custom_output_rules: list[DetectionRule] = []

    def get_active_rules(self, scan_type: ScanType) -> list[DetectionRule]:
        """Return a read-only snapshot list of active rules for the given boundary."""
        with self._lock:
            if scan_type == ScanType.INPUT:
                return [*INPUT_DETECTION_RULES, *self._custom_input_rules]
            return [*OUTPUT_DETECTION_RULES, *self._custom_output_rules]

    def register_approved_rule(self, scan_type: ScanType, rule: DetectionRule) -> None:
        """Activate an explicitly approved rule for the specified boundary."""
        with self._lock:
            existing_ids = {
                r.rule_id
                for r in (
                    [*INPUT_DETECTION_RULES, *self._custom_input_rules]
                    if scan_type == ScanType.INPUT
                    else [*OUTPUT_DETECTION_RULES, *self._custom_output_rules]
                )
            }
            if rule.rule_id in existing_ids:
                raise ValueError(f"Rule ID '{rule.rule_id}' is already active on {scan_type.value}.")
            if scan_type == ScanType.INPUT:
                self._custom_input_rules.append(rule)
            else:
                self._custom_output_rules.append(rule)

    def get_settings(self) -> SecuritySettings:
        with self._lock:
            return self._settings.model_copy()

    def update_settings(self, patch: SettingsUpdateRequest) -> SecuritySettings:
        with self._lock:
            data = self._settings.model_dump()
            updates = patch.model_dump(exclude_none=True)
            data.update(updates)
            if data["sanitize_threshold"] >= data["block_threshold"]:
                raise ValueError("sanitize_threshold must be strictly less than block_threshold")
            self._settings = SecuritySettings(**data)
            return self._settings.model_copy()

    def reset_settings(self) -> SecuritySettings:
        with self._lock:
            self._settings = SecuritySettings()
            return self._settings.model_copy()

    def _build_privacy_preview(self, sanitized_text: str, store_raw: bool) -> str:
        # Always sanitize sensitive values before creating any log preview.
        clipped = sanitized_text[:90] + ("..." if len(sanitized_text) > 90 else "")
        if store_raw:
            return clipped
        digest = hashlib.sha256(sanitized_text.encode("utf-8")).hexdigest()[:10]
        return f"[redacted-log sha256:{digest}] len={len(sanitized_text)}"

    def _record_log(self, response: ScanResponse, store_raw: bool) -> None:
        entry = LogEntry(
            scan_id=response.scan_id,
            timestamp=response.timestamp,
            scan_type=response.scan_type,
            decision=response.decision,
            risk_score=response.risk_score,
            detected_categories=response.detected_categories,
            matched_rule_ids=[r.rule_id for r in response.matched_rules],
            preview=self._build_privacy_preview(response.sanitized_text, store_raw),
            explanation=response.explanation,
        )
        with self._lock:
            self._logs.insert(0, entry)
            # Keep memory bounded
            if len(self._logs) > 500:
                self._logs = self._logs[:500]

    def scan_input(
        self,
        text: str,
        *,
        include_demo_response: bool = True,
        record_log: bool = True,
    ) -> ScanResponse:
        settings = self.get_settings()
        if len(text) > settings.max_input_chars:
            raise ValueError(
                f"Input length ({len(text)}) exceeds configured limit ({settings.max_input_chars} characters)."
            )

        risk_score, matched_rules, categories = score_text(
            text, self.get_active_rules(ScanType.INPUT)
        )
        sanitized_text, redactions = sanitize_text(text)
        decision, explanation, recommended_action = evaluate_policy(
            scan_type=ScanType.INPUT,
            risk_score=risk_score,
            matched_rules=matched_rules,
            categories=categories,
            settings=settings,
            redactions_applied=redactions,
        )

        demo_llm: Optional[DemoLLMResponse] = None
        if include_demo_response and decision != Decision.BLOCK:
            prompt_for_demo = sanitized_text if decision == Decision.SANITIZE else text
            raw_demo_reply = _generate_demo_reply(prompt_for_demo)
            out_scan = self.scan_output(raw_demo_reply, record_log=False)
            demo_llm = DemoLLMResponse(
                response_text=out_scan.sanitized_text,
                output_scan_decision=out_scan.decision,
                output_risk_score=out_scan.risk_score,
            )

        response = ScanResponse(
            scan_id=f"scan-{uuid.uuid4().hex[:12]}",
            scan_type=ScanType.INPUT,
            timestamp=_utc_now(),
            risk_score=risk_score,
            decision=decision,
            detected_categories=categories,
            matched_rules=matched_rules,
            explanation=explanation,
            recommended_action=recommended_action,
            original_text=text,
            sanitized_text=sanitized_text,
            demo_llm_response=demo_llm,
        )
        if record_log:
            self._record_log(response, settings.store_raw_prompts)
        return response

    def scan_output(self, text: str, *, record_log: bool = True) -> ScanResponse:
        settings = self.get_settings()
        if len(text) > settings.max_input_chars:
            raise ValueError(
                f"Output length ({len(text)}) exceeds configured limit ({settings.max_input_chars} characters)."
            )

        risk_score, matched_rules, categories = score_text(
            text, self.get_active_rules(ScanType.OUTPUT)
        )
        sanitized_text, redactions = sanitize_text(text)
        decision, explanation, recommended_action = evaluate_policy(
            scan_type=ScanType.OUTPUT,
            risk_score=risk_score,
            matched_rules=matched_rules,
            categories=categories,
            settings=settings,
            redactions_applied=redactions,
        )

        response = ScanResponse(
            scan_id=f"scan-{uuid.uuid4().hex[:12]}",
            scan_type=ScanType.OUTPUT,
            timestamp=_utc_now(),
            risk_score=risk_score,
            decision=decision,
            detected_categories=categories,
            matched_rules=matched_rules,
            explanation=explanation,
            recommended_action=recommended_action,
            original_text=text,
            sanitized_text=sanitized_text,
        )
        if record_log:
            self._record_log(response, settings.store_raw_prompts)
        return response

    def get_logs(
        self,
        *,
        decision: Optional[Decision] = None,
        scan_type: Optional[ScanType] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> list[LogEntry]:
        with self._lock:
            items = list(self._logs)

        if decision is not None:
            items = [item for item in items if item.decision == decision]
        if scan_type is not None:
            items = [item for item in items if item.scan_type == scan_type]
        if search:
            q = search.lower().strip()
            items = [
                item
                for item in items
                if q in item.scan_id.lower()
                or q in item.explanation.lower()
                or q in item.preview.lower()
                or any(q in c.value.lower() for c in item.detected_categories)
                or any(q in r.lower() for r in item.matched_rule_ids)
            ]
        return items[:limit]

    def get_stats(self) -> StatsResponse:
        with self._lock:
            items = list(self._logs)

        total = len(items)
        allowed = sum(1 for i in items if i.decision == Decision.ALLOW)
        sanitized = sum(1 for i in items if i.decision == Decision.SANITIZE)
        blocked = sum(1 for i in items if i.decision == Decision.BLOCK)
        input_scans = sum(1 for i in items if i.scan_type == ScanType.INPUT)
        output_scans = sum(1 for i in items if i.scan_type == ScanType.OUTPUT)

        category_counts: dict[str, int] = {cat.value: 0 for cat in ThreatCategory}
        for item in items:
            for cat in item.detected_categories:
                category_counts[cat.value] = category_counts.get(cat.value, 0) + 1

        avg_risk = round(sum(i.risk_score for i in items) / total, 2) if total > 0 else 0.0

        return StatsResponse(
            total_scans=total,
            allowed_count=allowed,
            sanitized_count=sanitized,
            blocked_count=blocked,
            input_scans=input_scans,
            output_scans=output_scans,
            category_counts=category_counts,
            average_risk_score=avg_risk,
        )


firewall_service = FirewallService()
