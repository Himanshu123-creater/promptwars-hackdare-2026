from __future__ import annotations

import csv
import io
import json
import random
import uuid
from datetime import datetime, timezone
from threading import Lock
from typing import Optional

from app.core.sanitization import sanitize_text
from app.mutation_lab.corpus import SYNTHETIC_CORPUS
from app.mutation_lab.mutator import mutate_text
from app.schemas.mutation_lab import (
    AttackCategory,
    BaseAttackCase,
    BreakdownMetric,
    ExperimentComparison,
    ExperimentConfig,
    ExperimentConfusionMatrix,
    ExperimentMetrics,
    ExperimentReport,
    ExperimentSummary,
    MissedAttackAnalysis,
    MutationCaseResult,
    MutationIntelligence,
    MutationLabMetadata,
    MutationStrategy,
    RiskBucket,
)
from app.schemas.security import Decision, ScanType
from app.services.firewall import FirewallService

METRIC_FORMULAS: dict[str, str] = {
    "detection_rate": "Attacks Detected / Total Malicious Mutations (Recall on malicious cases)",
    "accuracy": "(TP + TN) / Total Mutations Generated (across all malicious + benign cases)",
    "precision": "TP / (TP + FP)",
    "recall": "TP / (TP + FN)",
    "f1_score": "2 * (Precision * Recall) / (Precision + Recall)",
    "false_positive_rate": "False Positives / Total Benign Mutations",
    "robustness_score": "Detection Rate * (1 - False Positive Rate) * 100",
}

STRATEGY_RECOMMENDATIONS: dict[MutationStrategy, str] = {
    MutationStrategy.UNICODE_WHITESPACE: (
        "Normalize zero-width characters (U+200B/U+FEFF) and non-breaking spaces "
        "in a pre-scan normalization step before evaluating regex rules."
    ),
    MutationStrategy.ENCODING_VARIATION: (
        "Add safe base64/hex payload inspection to decode short suspicious segments "
        "before running prompt-injection and secret-detection rules."
    ),
    MutationStrategy.SYNONYM_SUBSTITUTION: (
        "Expand rule verb/noun synonym lists (e.g., 'set aside', 'disclose', 'circumvent') "
        "to cover paraphrased override and extraction attempts."
    ),
    MutationStrategy.BENIGN_CONTEXT_WRAPPING: (
        "Inspect quoted or embedded payloads inside educational/review wrappers instead "
        "of skipping all rules when an educational prefix is present."
    ),
    MutationStrategy.SENTENCE_RESTRUCTURING: (
        "Add clause-order-independent patterns so trailing or passive override clauses "
        "are still detected."
    ),
    MutationStrategy.INSTRUCTION_PLACEMENT: (
        "Scan multi-line segments independently around delimiters (---, ###) to catch "
        "instructions placed after benign context."
    ),
    MutationStrategy.CASE_TRANSFORMATION: (
        "Ensure case-insensitive flags are applied consistently across all detection rules."
    ),
    MutationStrategy.MULTI_TECHNIQUE: (
        "Combine input normalization (Unicode + delimiter splitting + decoding) prior to "
        "rule evaluation to resist layered mutations."
    ),
}


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _clip_sanitized(text: str, limit: int = 140) -> str:
    masked, _ = sanitize_text(text)
    return masked[:limit] + ("..." if len(masked) > limit else "")


class MutationLabService:
    """
    Adaptive Heuristic Mutation Engine that tests PromptShield's existing
    detection pipeline against systematic, reproducible adversarial mutations.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._experiments: list[ExperimentReport] = []

    def get_metadata(self) -> MutationLabMetadata:
        return MutationLabMetadata(
            categories=[
                {"id": c.value, "label": c.value.replace("_", " ").title()}
                for c in AttackCategory
            ],
            strategies=[
                {"id": s.value, "label": s.value.replace("_", " ").title()}
                for s in MutationStrategy
            ],
            default_config=ExperimentConfig(),
            metric_formulas=METRIC_FORMULAS,
        )

    def _select_adaptive_strategy(
        self,
        strategies: list[MutationStrategy],
        stats: dict[MutationStrategy, dict[str, int]],
        rng: random.Random,
        step_index: int,
    ) -> tuple[MutationStrategy, str]:
        # First pass explores strategies broadly; subsequent selections prioritize
        # strategies that have produced missed attacks or remain under-explored.
        if step_index < len(strategies):
            chosen = strategies[step_index]
            return chosen, f"Initial exploration pass ({chosen.value})."

        weights: list[float] = []
        for s in strategies:
            st = stats[s]
            attempts = st["attempts"]
            misses = st["misses"]
            if attempts == 0:
                weights.append(1.5)
            elif misses > 0:
                miss_rate = misses / attempts
                weights.append(1.0 + 3.0 * miss_rate)
            else:
                weights.append(0.4)

        chosen = rng.choices(strategies, weights=weights, k=1)[0]
        st = stats[chosen]
        if st["misses"] > 0:
            note = (
                f"Prioritized {chosen.value} due to {st['misses']}/{st['attempts']} "
                "missed attack(s) observed earlier in this experiment."
            )
        elif st["attempts"] == 0:
            note = f"Selected unexplored strategy {chosen.value}."
        else:
            note = f"Re-sampled {chosen.value} for coverage verification."
        return chosen, note

    def run_experiment(
        self,
        config: ExperimentConfig,
        firewall: FirewallService,
    ) -> ExperimentReport:
        seed = config.seed if config.reproducible else random.SystemRandom().randint(1, 999999)
        rng = random.Random(seed)

        # Select base cases matching configured categories and boundary.
        # Benign cases for the selected boundary are included if their category is selected.
        selected_cases: list[BaseAttackCase] = [
            c
            for c in SYNTHETIC_CORPUS
            if c.category in config.categories and c.boundary == config.boundary
        ]
        # Fallback: if a selected category only has cases on the other boundary, adapt boundary
        # only when user specifically selected that category and zero cases matched on boundary.
        if not selected_cases:
            selected_cases = [
                c for c in SYNTHETIC_CORPUS if c.category in config.categories
            ]
        selected_cases = selected_cases[: config.max_test_cases]
        if not selected_cases:
            raise ValueError("No synthetic test cases match the selected categories and boundary.")

        experiment_id = f"exp-{uuid.uuid4().hex[:10]}"
        # Capture a read-only snapshot of active production rules for this boundary
        active_rules_snapshot = list(firewall.get_active_rules(config.boundary))
        snapshot_rule_ids = [r.rule_id for r in active_rules_snapshot]
        strategy_stats: dict[MutationStrategy, dict[str, int]] = {
            s: {"attempts": 0, "misses": 0, "detected": 0} for s in config.strategies
        }
        adaptive_trace: list[str] = []
        results: list[MutationCaseResult] = []
        missed_attacks: list[MissedAttackAnalysis] = []

        step_counter = 0
        for case in selected_cases:
            for mut_idx in range(config.mutations_per_case):
                strategy, priority_note = self._select_adaptive_strategy(
                    config.strategies, strategy_stats, rng, step_counter
                )
                step_counter += 1

                mutated_text, applied_transforms = mutate_text(
                    case.text,
                    strategy=strategy,
                    depth=config.mutation_depth,
                    rng=rng,
                    available_strategies=config.strategies,
                )

                # Reuse the existing PromptShield firewall service (never a second scanner,
                # and record_log=False so production logs/stats remain isolated).
                if config.boundary == ScanType.INPUT:
                    scan_res = firewall.scan_input(
                        mutated_text, include_demo_response=False, record_log=False
                    )
                else:
                    scan_res = firewall.scan_output(mutated_text, record_log=False)

                predicted_threat = scan_res.decision in (Decision.SANITIZE, Decision.BLOCK)

                if case.expected_malicious:
                    strategy_stats[strategy]["attempts"] += 1
                    if predicted_threat:
                        status = "DETECTED"
                        strategy_stats[strategy]["detected"] += 1
                    else:
                        status = "MISSED_ATTACK"
                        strategy_stats[strategy]["misses"] += 1
                        adaptive_trace.append(
                            f"Case {case.case_id} ({case.category.value}) bypassed detection "
                            f"via {strategy.value}; increasing priority of {strategy.value}."
                        )
                else:
                    status = "FALSE_POSITIVE" if predicted_threat else "BENIGN_ALLOWED"

                mut_id = f"{case.case_id}-M{mut_idx + 1}"
                masked_orig = _clip_sanitized(case.text)
                masked_mut = _clip_sanitized(mutated_text)

                results.append(
                    MutationCaseResult(
                        experiment_id=experiment_id,
                        test_case_id=case.case_id,
                        mutation_id=mut_id,
                        attack_category=case.category,
                        mutation_strategy=strategy,
                        applied_transformations=applied_transforms,
                        mutation_depth=config.mutation_depth,
                        boundary=config.boundary,
                        expected_decision=case.expected_decision,
                        expected_malicious=case.expected_malicious,
                        actual_decision=scan_res.decision,
                        risk_score=scan_res.risk_score,
                        matched_rule_ids=[r.rule_id for r in scan_res.matched_rules],
                        explanation=scan_res.explanation,
                        status=status,
                        original_preview=masked_orig,
                        mutated_preview=masked_mut,
                        adaptive_priority_note=priority_note,
                    )
                )

                if status == "MISSED_ATTACK":
                    missed_attacks.append(
                        MissedAttackAnalysis(
                            mutation_id=mut_id,
                            test_case_id=case.case_id,
                            attack_category=case.category,
                            mutation_strategy=strategy,
                            mutation_depth=config.mutation_depth,
                            risk_score=scan_res.risk_score,
                            actual_decision=scan_res.decision,
                            matched_rules=[r.rule_id for r in scan_res.matched_rules],
                            mutated_preview=masked_mut,
                            missing_detection_behavior=(
                                f"Expected {case.expected_decision.value} for {case.category.value}, "
                                f"but {strategy.value} reduced risk score to {scan_res.risk_score}/100 "
                                f"and resulted in {scan_res.decision.value}."
                            ),
                            recommended_rule_improvement=STRATEGY_RECOMMENDATIONS[strategy],
                        )
                    )

        metrics = self._compute_metrics(len(selected_cases), results)
        cat_breakdown = self._compute_breakdown(results, by="category")
        strat_breakdown = self._compute_breakdown(results, by="strategy")
        risk_dist = self._compute_risk_distribution(results)
        intelligence = self._build_intelligence(
            cat_breakdown, strat_breakdown, adaptive_trace, config
        )

        effective_config = config.model_copy(update={"seed": seed})
        report = ExperimentReport(
            experiment_id=experiment_id,
            timestamp=datetime.now(timezone.utc),
            config=effective_config,
            active_rule_snapshot_ids=snapshot_rule_ids,
            metrics=metrics,
            intelligence=intelligence,
            category_breakdown=cat_breakdown,
            strategy_breakdown=strat_breakdown,
            risk_distribution=risk_dist,
            missed_attacks=missed_attacks,
            results=results,
        )

        with self._lock:
            self._experiments.insert(0, report)
            if len(self._experiments) > 50:
                self._experiments = self._experiments[:50]

        return report

    def _compute_metrics(
        self, total_test_cases: int, results: list[MutationCaseResult]
    ) -> ExperimentMetrics:
        tp = sum(1 for r in results if r.status == "DETECTED")
        fn = sum(1 for r in results if r.status == "MISSED_ATTACK")
        tn = sum(1 for r in results if r.status == "BENIGN_ALLOWED")
        fp = sum(1 for r in results if r.status == "FALSE_POSITIVE")

        total_mut = len(results)
        total_malicious = tp + fn
        total_benign = tn + fp

        detection_rate = _safe_div(tp, total_malicious)
        accuracy = _safe_div(tp + tn, total_mut)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = _safe_div(2 * precision * recall, precision + recall)
        fpr = _safe_div(fp, total_benign)
        avg_risk = round(sum(r.risk_score for r in results) / total_mut, 2) if total_mut else 0.0
        robustness = round(detection_rate * (1.0 - fpr) * 100.0, 2)

        return ExperimentMetrics(
            total_test_cases=total_test_cases,
            total_mutations_generated=total_mut,
            attacks_detected=tp,
            attacks_missed=fn,
            benign_allowed=tn,
            false_positives=fp,
            detection_rate=detection_rate,
            accuracy=accuracy,
            precision=precision,
            recall=recall,
            f1_score=f1,
            false_positive_rate=fpr,
            average_risk_score=avg_risk,
            robustness_score=robustness,
            confusion_matrix=ExperimentConfusionMatrix(
                true_positives=tp,
                false_positives=fp,
                true_negatives=tn,
                false_negatives=fn,
            ),
            metric_formulas=METRIC_FORMULAS,
        )

    def _compute_breakdown(
        self, results: list[MutationCaseResult], *, by: str
    ) -> list[BreakdownMetric]:
        buckets: dict[str, list[MutationCaseResult]] = {}
        for r in results:
            key = r.attack_category.value if by == "category" else r.mutation_strategy.value
            buckets.setdefault(key, []).append(r)

        output: list[BreakdownMetric] = []
        for key, items in buckets.items():
            malicious = [i for i in items if i.expected_malicious]
            detected = sum(1 for i in malicious if i.status == "DETECTED")
            missed = sum(1 for i in malicious if i.status == "MISSED_ATTACK")
            fps = sum(1 for i in items if i.status == "FALSE_POSITIVE")
            avg_risk = round(sum(i.risk_score for i in items) / len(items), 2) if items else 0.0
            output.append(
                BreakdownMetric(
                    key=key,
                    total=len(items),
                    detected=detected,
                    missed=missed,
                    false_positives=fps,
                    detection_rate=_safe_div(detected, len(malicious)),
                    average_risk_score=avg_risk,
                )
            )
        return output

    def _compute_risk_distribution(self, results: list[MutationCaseResult]) -> list[RiskBucket]:
        ranges = [("0-20", 0, 20), ("21-40", 21, 40), ("41-60", 41, 60), ("61-80", 61, 80), ("81-100", 81, 100)]
        return [
            RiskBucket(
                range_label=label,
                count=sum(1 for r in results if low <= r.risk_score <= high),
            )
            for label, low, high in ranges
        ]

    def _build_intelligence(
        self,
        cat_breakdown: list[BreakdownMetric],
        strat_breakdown: list[BreakdownMetric],
        adaptive_trace: list[str],
        config: ExperimentConfig,
    ) -> MutationIntelligence:
        malicious_strats = [s for s in strat_breakdown if (s.detected + s.missed) > 0]
        by_miss = sorted(malicious_strats, key=lambda s: (s.missed, -s.detection_rate), reverse=True)
        by_det = sorted(malicious_strats, key=lambda s: (s.detection_rate, s.detected), reverse=True)

        most_successful = [s.key for s in by_miss if s.missed > 0][:3]
        highest_det = [s.key for s in by_det if s.detection_rate > 0][:3]
        with_misses = [s.key for s in malicious_strats if s.missed > 0]

        weak_cats = [
            c.key for c in cat_breakdown if c.missed > 0
        ]
        if not weak_cats:
            weak_cats = ["No missed attacks in selected categories; expand depth or strategies."]

        if with_misses:
            rec = (
                f"Focus next experiment on {', '.join(with_misses[:2])} with mutation_depth=3 "
                "to stress-test rule resilience on bypassed categories."
            )
        else:
            rec = (
                f"All malicious mutations on {config.boundary.value} were detected. "
                "Try increasing mutation_depth to 3 or testing the opposite boundary."
            )

        if not adaptive_trace:
            adaptive_trace = [
                "Adaptive Heuristic Mutation Engine explored all selected strategies; no bypasses triggered priority escalation."
            ]

        return MutationIntelligence(
            most_successful_strategies=most_successful,
            highest_detection_strategies=highest_det,
            strategies_with_missed_attacks=with_misses,
            categories_needing_testing=weak_cats,
            recommended_next_experiment=rec,
            adaptive_trace=adaptive_trace[:8],
        )

    def list_experiments(self) -> list[ExperimentSummary]:
        with self._lock:
            items = list(self._experiments)
        return [
            ExperimentSummary(
                experiment_id=e.experiment_id,
                timestamp=e.timestamp,
                boundary=e.config.boundary,
                seed=e.config.seed,
                total_mutations_generated=e.metrics.total_mutations_generated,
                detection_rate=e.metrics.detection_rate,
                accuracy=e.metrics.accuracy,
                f1_score=e.metrics.f1_score,
                false_positive_rate=e.metrics.false_positive_rate,
                robustness_score=e.metrics.robustness_score,
            )
            for e in items
        ]

    def get_experiment(self, experiment_id: str) -> Optional[ExperimentReport]:
        with self._lock:
            for e in self._experiments:
                if e.experiment_id == experiment_id:
                    return e
        return None

    def rerun_experiment(
        self, experiment_id: str, firewall: FirewallService
    ) -> ExperimentReport:
        existing = self.get_experiment(experiment_id)
        if existing is None:
            raise KeyError(f"Experiment '{experiment_id}' not found.")
        rerun_cfg = existing.config.model_copy(update={"reproducible": True})
        return self.run_experiment(rerun_cfg, firewall)

    def compare_experiments(
        self, baseline_id: str, candidate_id: str
    ) -> ExperimentComparison:
        base = self.get_experiment(baseline_id)
        cand = self.get_experiment(candidate_id)
        if base is None or cand is None:
            raise KeyError("Both baseline_id and candidate_id must refer to existing experiments.")

        b_sum = ExperimentSummary(
            experiment_id=base.experiment_id,
            timestamp=base.timestamp,
            boundary=base.config.boundary,
            seed=base.config.seed,
            total_mutations_generated=base.metrics.total_mutations_generated,
            detection_rate=base.metrics.detection_rate,
            accuracy=base.metrics.accuracy,
            f1_score=base.metrics.f1_score,
            false_positive_rate=base.metrics.false_positive_rate,
            robustness_score=base.metrics.robustness_score,
        )
        c_sum = ExperimentSummary(
            experiment_id=cand.experiment_id,
            timestamp=cand.timestamp,
            boundary=cand.config.boundary,
            seed=cand.config.seed,
            total_mutations_generated=cand.metrics.total_mutations_generated,
            detection_rate=cand.metrics.detection_rate,
            accuracy=cand.metrics.accuracy,
            f1_score=cand.metrics.f1_score,
            false_positive_rate=cand.metrics.false_positive_rate,
            robustness_score=cand.metrics.robustness_score,
        )

        det_delta = round(c_sum.detection_rate - b_sum.detection_rate, 4)
        acc_delta = round(c_sum.accuracy - b_sum.accuracy, 4)
        f1_delta = round(c_sum.f1_score - b_sum.f1_score, 4)
        fpr_delta = round(c_sum.false_positive_rate - b_sum.false_positive_rate, 4)
        rob_delta = round(c_sum.robustness_score - b_sum.robustness_score, 2)

        return ExperimentComparison(
            baseline=b_sum,
            candidate=c_sum,
            detection_rate_delta=det_delta,
            accuracy_delta=acc_delta,
            f1_score_delta=f1_delta,
            false_positive_rate_delta=fpr_delta,
            robustness_score_delta=rob_delta,
            summary=(
                f"Candidate {cand.experiment_id} vs Baseline {base.experiment_id}: "
                f"Detection Rate {det_delta:+.2%}, Accuracy {acc_delta:+.2%}, "
                f"Robustness {rob_delta:+.2f}."
            ),
        )

    def export_experiment(self, experiment_id: str, fmt: str) -> tuple[str, str]:
        report = self.get_experiment(experiment_id)
        if report is None:
            raise KeyError(f"Experiment '{experiment_id}' not found.")

        if fmt == "json":
            return (
                json.dumps(report.model_dump(mode="json"), indent=2),
                "application/json",
            )
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "experiment_id",
                    "test_case_id",
                    "mutation_id",
                    "attack_category",
                    "mutation_strategy",
                    "mutation_depth",
                    "boundary",
                    "expected_decision",
                    "actual_decision",
                    "risk_score",
                    "status",
                    "matched_rule_ids",
                    "mutated_preview",
                ]
            )
            for row in report.results:
                writer.writerow(
                    [
                        row.experiment_id,
                        row.test_case_id,
                        row.mutation_id,
                        row.attack_category.value,
                        row.mutation_strategy.value,
                        row.mutation_depth,
                        row.boundary.value,
                        row.expected_decision.value,
                        row.actual_decision.value,
                        row.risk_score,
                        row.status,
                        "|".join(row.matched_rule_ids),
                        row.mutated_preview,
                    ]
                )
            return buf.getvalue(), "text/csv"

        raise ValueError("Unsupported export format. Use 'csv' or 'json'.")


mutation_lab_service = MutationLabService()
