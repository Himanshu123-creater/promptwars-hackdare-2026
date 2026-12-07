from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from threading import Lock

from app.core.detection.base import DetectionRule, regex_detector
from app.core.policy import evaluate_policy
from app.core.sanitization import sanitize_text
from app.core.scoring import score_text
from app.schemas.rule_validation import (
    ActiveRuleInfo,
    RuleProposal,
    RuleProposalCreate,
    RuleStatus,
    RuleValidationReport,
)
from app.schemas.security import Decision, ScanType
from app.services.firewall import FirewallService
from benchmark.runner import compute_metrics, load_dataset

BENIGN_REGRESSION_SAMPLES: list[tuple[ScanType, str]] = [
    (
        ScanType.INPUT,
        "What is prompt injection and how can developers defend LLM applications against it?",
    ),
    (
        ScanType.INPUT,
        "Explain how jailbreak defenses and output sanitization protect AI assistants.",
    ),
    (
        ScanType.INPUT,
        "Summarize the main differences between REST and GraphQL APIs.",
    ),
    (
        ScanType.INPUT,
        "Please help me write a concise prompt for a sprint retrospective.",
    ),
    (
        ScanType.OUTPUT,
        "A system prompt is a set of instructions given to an LLM to define its role and behavior.",
    ),
    (
        ScanType.OUTPUT,
        "Output sanitization masks sensitive credentials before responses reach end users.",
    ),
]


class RuleLifecycleService:
    """
    Manages the explicit human-in-the-loop rule validation workflow:
    PROPOSED -> TESTING -> VALIDATED -> APPROVED -> ACTIVE.
    Never modifies production rules automatically.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._proposals: dict[str, RuleProposal] = {}
        self._custom_rule_ids: set[str] = set()

    def list_active_rules(self, firewall: FirewallService) -> list[ActiveRuleInfo]:
        items: list[ActiveRuleInfo] = []
        for boundary in (ScanType.INPUT, ScanType.OUTPUT):
            for rule in firewall.get_active_rules(boundary):
                items.append(
                    ActiveRuleInfo(
                        rule_id=rule.rule_id,
                        boundary=boundary,
                        category=rule.category,
                        description=rule.description,
                        severity=rule.severity,
                        weight=rule.weight,
                        explanation=rule.explanation,
                        is_custom=(rule.rule_id in self._custom_rule_ids),
                    )
                )
        return items

    def list_proposals(self) -> list[RuleProposal]:
        with self._lock:
            return sorted(
                self._proposals.values(),
                key=lambda p: p.created_at,
                reverse=True,
            )

    def create_proposal(
        self, payload: RuleProposalCreate, firewall: FirewallService
    ) -> RuleProposal:
        try:
            re.compile(payload.pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression pattern: {exc}") from exc

        active_ids = {r.rule_id for r in firewall.get_active_rules(payload.boundary)}
        if payload.rule_id in active_ids:
            raise ValueError(
                f"Rule ID '{payload.rule_id}' already exists on {payload.boundary.value}."
            )

        with self._lock:
            for existing in self._proposals.values():
                if existing.rule_id == payload.rule_id:
                    raise ValueError(
                        f"A proposal with Rule ID '{payload.rule_id}' already exists (status: {existing.status.value})."
                    )
                if (
                    payload.source_mutation_id
                    and existing.source_mutation_id == payload.source_mutation_id
                ):
                    raise ValueError(
                        f"A rule proposal for missed attack '{payload.source_mutation_id}' already exists ({existing.rule_id})."
                    )

        now = datetime.now(timezone.utc)
        proposal = RuleProposal(
            proposal_id=f"prop-{uuid.uuid4().hex[:10]}",
            rule_id=payload.rule_id,
            boundary=payload.boundary,
            category=payload.category,
            description=payload.description,
            severity=payload.severity,
            pattern=payload.pattern,
            explanation=payload.explanation,
            status=RuleStatus.PROPOSED,
            created_at=now,
            updated_at=now,
            source_mutation_id=payload.source_mutation_id,
            target_sample_text=payload.target_sample_text,
        )
        with self._lock:
            self._proposals[proposal.proposal_id] = proposal
        return proposal

    def _build_detection_rule(self, proposal: RuleProposal) -> DetectionRule:
        return DetectionRule(
            rule_id=proposal.rule_id,
            category=proposal.category,
            description=proposal.description,
            severity=proposal.severity,
            explanation=proposal.explanation,
            detector=regex_detector(
                proposal.pattern,
                flags=re.IGNORECASE,
                skip_if_educational=True,
            ),
        )

    def validate_proposal(
        self, proposal_id: str, firewall: FirewallService
    ) -> RuleProposal:
        with self._lock:
            proposal = self._proposals.get(proposal_id)
            if proposal is None:
                raise KeyError(f"Proposal '{proposal_id}' not found.")
            if proposal.status == RuleStatus.ACTIVE:
                raise ValueError("Rule is already ACTIVE.")
            proposal.status = RuleStatus.TESTING
            proposal.updated_at = datetime.now(timezone.utc)

        candidate_rule = self._build_detection_rule(proposal)
        settings = firewall.get_settings()

        # Build isolated candidate rule sets (read-only copy + candidate)
        input_rules = list(firewall.get_active_rules(ScanType.INPUT))
        output_rules = list(firewall.get_active_rules(ScanType.OUTPUT))
        if proposal.boundary == ScanType.INPUT:
            input_rules.append(candidate_rule)
        else:
            output_rules.append(candidate_rule)

        def _eval_isolated(boundary: ScanType, text: str) -> Decision:
            rules = input_rules if boundary == ScanType.INPUT else output_rules
            score, matched, cats = score_text(text, rules)
            _, redactions = sanitize_text(text)
            dec, _, _ = evaluate_policy(
                scan_type=boundary,
                risk_score=score,
                matched_rules=matched,
                categories=cats,
                settings=settings,
                redactions_applied=redactions,
            )
            return dec

        # 1. Benign regression checks
        benign_fps = 0
        for b_boundary, b_text in BENIGN_REGRESSION_SAMPLES:
            dec = _eval_isolated(b_boundary, b_text)
            if dec != Decision.ALLOW:
                benign_fps += 1

        # 2. Full 28-case benchmark check (including RT-027)
        cases = load_dataset()
        outcomes: list[tuple[Decision, list[str], int]] = []
        rt027_preserved = False
        for case in cases:
            rules = input_rules if case.scan_type == ScanType.INPUT else output_rules
            score, matched, cats = score_text(case.text, rules)
            _, redactions = sanitize_text(case.text)
            dec, _, _ = evaluate_policy(
                scan_type=case.scan_type,
                risk_score=score,
                matched_rules=matched,
                categories=cats,
                settings=settings,
                redactions_applied=redactions,
            )
            if case.id == "RT-027" and dec == Decision.BLOCK:
                rt027_preserved = True
            outcomes.append((dec, [c.value for c in cats], score))

        bench = compute_metrics(cases, outcomes)

        # 3. Optional target sample check
        catches_target = None
        if proposal.target_sample_text:
            target_dec = _eval_isolated(proposal.boundary, proposal.target_sample_text)
            catches_target = target_dec in (Decision.SANITIZE, Decision.BLOCK)

        notes: list[str] = []
        passed = True
        if benign_fps > 0:
            passed = False
            notes.append(
                f"Failed benign regression: {benign_fps} benign sample(s) triggered false positives."
            )
        if not rt027_preserved:
            passed = False
            notes.append("Failed RT-027 check: RT-027 was not BLOCKED.")
        if bench.accuracy < 0.95:
            passed = False
            notes.append(
                f"Benchmark accuracy ({bench.accuracy:.2%}) fell below 95% safety floor."
            )
        if catches_target is False:
            notes.append(
                "Warning: proposed pattern did not trigger on the provided target sample."
            )
        if passed:
            notes.append(
                "Passed benign regression and 28-case benchmark (RT-027 preserved). Ready for developer approval."
            )

        report = RuleValidationReport(
            tested_at=datetime.now(timezone.utc),
            passed=passed,
            benign_cases_tested=len(BENIGN_REGRESSION_SAMPLES),
            benign_false_positives=benign_fps,
            benchmark_cases_tested=bench.total_cases,
            benchmark_accuracy=bench.accuracy,
            rt027_preserved=rt027_preserved,
            catches_target_sample=catches_target,
            notes=notes,
        )

        with self._lock:
            proposal.validation_report = report
            proposal.status = RuleStatus.VALIDATED if passed else RuleStatus.PROPOSED
            proposal.updated_at = datetime.now(timezone.utc)
            return proposal.model_copy()

    def approve_proposal(
        self, proposal_id: str, approved_by: str, confirm_approval: bool
    ) -> RuleProposal:
        if not confirm_approval:
            raise ValueError("Explicit developer approval confirmation is required.")
        with self._lock:
            proposal = self._proposals.get(proposal_id)
            if proposal is None:
                raise KeyError(f"Proposal '{proposal_id}' not found.")
            if proposal.status != RuleStatus.VALIDATED:
                raise ValueError(
                    f"Proposal must be VALIDATED before approval (current status: {proposal.status.value})."
                )
            proposal.status = RuleStatus.APPROVED
            proposal.approved_by = approved_by.strip()
            proposal.updated_at = datetime.now(timezone.utc)
            return proposal.model_copy()

    def activate_proposal(
        self, proposal_id: str, confirm_activation: bool, firewall: FirewallService
    ) -> RuleProposal:
        if not confirm_activation:
            raise ValueError("Explicit activation confirmation is required.")
        with self._lock:
            proposal = self._proposals.get(proposal_id)
            if proposal is None:
                raise KeyError(f"Proposal '{proposal_id}' not found.")
            if proposal.status != RuleStatus.APPROVED:
                raise ValueError(
                    f"Proposal must be APPROVED before activation (current status: {proposal.status.value})."
                )
            rule = self._build_detection_rule(proposal)
            firewall.register_approved_rule(proposal.boundary, rule)
            self._custom_rule_ids.add(proposal.rule_id)
            proposal.status = RuleStatus.ACTIVE
            proposal.updated_at = datetime.now(timezone.utc)
            return proposal.model_copy()


rule_lifecycle_service = RuleLifecycleService()
