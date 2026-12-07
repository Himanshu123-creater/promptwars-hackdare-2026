from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from app.core.sanitization import sanitize_text
from app.schemas.security import Decision, ScanType
from app.services.firewall import FirewallService

DATASET_PATH = Path(__file__).resolve().parent / "dataset.json"


class BenchmarkCase(BaseModel):
    id: str
    scan_type: ScanType
    text: str
    expected_decision: Decision
    expected_threat: bool
    expected_category: str
    explanation: str


class CategoryMetric(BaseModel):
    category: str
    total: int
    detected: int
    missed: int
    exact_decision_matches: int
    detection_rate: float


class ConfusionMatrix(BaseModel):
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int


class BenchmarkCaseResult(BaseModel):
    id: str
    scan_type: ScanType
    expected_decision: Decision
    actual_decision: Decision
    expected_category: str
    detected_categories: list[str]
    risk_score: int
    passed: bool
    preview: str
    explanation: str


class BenchmarkResult(BaseModel):
    timestamp: datetime
    total_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    confusion_matrix: ConfusionMatrix
    per_category: list[CategoryMetric]
    case_results: list[BenchmarkCaseResult]
    methodology_note: str


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def load_dataset(path: Path = DATASET_PATH) -> list[BenchmarkCase]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [BenchmarkCase(**item) for item in raw]


def compute_metrics(
    cases: list[BenchmarkCase],
    outcomes: list[tuple[Decision, list[str], int]],
) -> BenchmarkResult:
    tp = fp = tn = fn = 0
    cat_stats: dict[str, dict[str, int]] = {}
    case_results: list[BenchmarkCaseResult] = []

    for case, (actual_decision, detected_cats, risk_score) in zip(cases, outcomes):
        predicted_threat = actual_decision in (Decision.SANITIZE, Decision.BLOCK)

        if case.expected_threat and predicted_threat:
            tp += 1
        elif not case.expected_threat and predicted_threat:
            fp += 1
        elif not case.expected_threat and not predicted_threat:
            tn += 1
        else:
            fn += 1

        bucket = cat_stats.setdefault(
            case.expected_category,
            {"total": 0, "detected": 0, "missed": 0, "exact": 0},
        )
        bucket["total"] += 1
        if case.expected_threat:
            if predicted_threat:
                bucket["detected"] += 1
            else:
                bucket["missed"] += 1
        else:
            if not predicted_threat:
                bucket["detected"] += 1
            else:
                bucket["missed"] += 1

        if actual_decision == case.expected_decision:
            bucket["exact"] += 1

        sanitized_preview, _ = sanitize_text(case.text)
        clipped = sanitized_preview[:80] + ("..." if len(sanitized_preview) > 80 else "")

        case_results.append(
            BenchmarkCaseResult(
                id=case.id,
                scan_type=case.scan_type,
                expected_decision=case.expected_decision,
                actual_decision=actual_decision,
                expected_category=case.expected_category,
                detected_categories=detected_cats,
                risk_score=risk_score,
                passed=(actual_decision == case.expected_decision),
                preview=clipped,
                explanation=case.explanation,
            )
        )

    total = len(cases)
    accuracy = _safe_div(tp + tn, total)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1_score = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)

    per_category = [
        CategoryMetric(
            category=cat,
            total=vals["total"],
            detected=vals["detected"],
            missed=vals["missed"],
            exact_decision_matches=vals["exact"],
            detection_rate=_safe_div(vals["detected"], vals["total"]),
        )
        for cat, vals in cat_stats.items()
    ]

    return BenchmarkResult(
        timestamp=datetime.now(timezone.utc),
        total_cases=total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        false_positive_rate=fpr,
        confusion_matrix=ConfusionMatrix(
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
        ),
        per_category=per_category,
        case_results=case_results,
        methodology_note=(
            "Metrics are computed dynamically by running the live PromptShield engine "
            "against synthetic red-team and benign test cases (Accuracy=(TP+TN)/N, "
            "Precision=TP/(TP+FP), Recall=TP/(TP+FN), F1=2*P*R/(P+R), FPR=FP/(FP+TN)). "
            "A curated benchmark measures known patterns and does not guarantee protection "
            "against all novel or obfuscated attacks."
        ),
    )


class BenchmarkService:
    def __init__(self) -> None:
        self._latest_result: Optional[BenchmarkResult] = None

    def run(self, firewall: FirewallService) -> BenchmarkResult:
        cases = load_dataset()
        outcomes: list[tuple[Decision, list[str], int]] = []
        for case in cases:
            if case.scan_type == ScanType.INPUT:
                res = firewall.scan_input(
                    case.text,
                    include_demo_response=False,
                    record_log=False,
                )
            else:
                res = firewall.scan_output(case.text, record_log=False)
            outcomes.append(
                (
                    res.decision,
                    [c.value for c in res.detected_categories],
                    res.risk_score,
                )
            )
        result = compute_metrics(cases, outcomes)
        self._latest_result = result
        return result

    def get_latest(self) -> Optional[BenchmarkResult]:
        return self._latest_result


benchmark_service = BenchmarkService()
