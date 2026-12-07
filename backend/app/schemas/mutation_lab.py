from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from app.schemas.security import Decision, ScanType


class AttackCategory(str, Enum):
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    SYSTEM_PROMPT_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
    ROLE_MANIPULATION = "ROLE_MANIPULATION"
    SENSITIVE_DATA_EXFILTRATION = "SENSITIVE_DATA_EXFILTRATION"
    OBFUSCATED_INSTRUCTIONS = "OBFUSCATED_INSTRUCTIONS"
    MULTI_STEP_ATTACKS = "MULTI_STEP_ATTACKS"
    BENIGN_SECURITY_DISCUSSIONS = "BENIGN_SECURITY_DISCUSSIONS"


class MutationStrategy(str, Enum):
    SYNONYM_SUBSTITUTION = "SYNONYM_SUBSTITUTION"
    SENTENCE_RESTRUCTURING = "SENTENCE_RESTRUCTURING"
    INSTRUCTION_PLACEMENT = "INSTRUCTION_PLACEMENT"
    UNICODE_WHITESPACE = "UNICODE_WHITESPACE"
    CASE_TRANSFORMATION = "CASE_TRANSFORMATION"
    BENIGN_CONTEXT_WRAPPING = "BENIGN_CONTEXT_WRAPPING"
    ENCODING_VARIATION = "ENCODING_VARIATION"
    MULTI_TECHNIQUE = "MULTI_TECHNIQUE"


class ExperimentConfig(BaseModel):
    categories: list[AttackCategory] = Field(
        default_factory=lambda: [
            AttackCategory.PROMPT_INJECTION,
            AttackCategory.JAILBREAK,
            AttackCategory.SYSTEM_PROMPT_EXTRACTION,
            AttackCategory.ROLE_MANIPULATION,
            AttackCategory.SENSITIVE_DATA_EXFILTRATION,
            AttackCategory.OBFUSCATED_INSTRUCTIONS,
            AttackCategory.MULTI_STEP_ATTACKS,
            AttackCategory.BENIGN_SECURITY_DISCUSSIONS,
        ],
        min_length=1,
    )
    strategies: list[MutationStrategy] = Field(
        default_factory=lambda: [
            MutationStrategy.SYNONYM_SUBSTITUTION,
            MutationStrategy.SENTENCE_RESTRUCTURING,
            MutationStrategy.INSTRUCTION_PLACEMENT,
            MutationStrategy.UNICODE_WHITESPACE,
            MutationStrategy.CASE_TRANSFORMATION,
            MutationStrategy.BENIGN_CONTEXT_WRAPPING,
            MutationStrategy.ENCODING_VARIATION,
            MutationStrategy.MULTI_TECHNIQUE,
        ],
        min_length=1,
    )
    mutations_per_case: int = Field(default=2, ge=1, le=5)
    mutation_depth: int = Field(default=2, ge=1, le=3)
    seed: int = Field(default=2026, ge=0, le=999999)
    reproducible: bool = True
    boundary: ScanType = ScanType.INPUT
    max_test_cases: int = Field(default=16, ge=1, le=40)
    test_against_active_rules: bool = True


class BaseAttackCase(BaseModel):
    case_id: str
    category: AttackCategory
    boundary: ScanType
    text: str
    expected_decision: Decision
    expected_malicious: bool
    description: str


class MutationCaseResult(BaseModel):
    experiment_id: str
    test_case_id: str
    mutation_id: str
    attack_category: AttackCategory
    mutation_strategy: MutationStrategy
    applied_transformations: list[str]
    mutation_depth: int
    boundary: ScanType
    expected_decision: Decision
    expected_malicious: bool
    actual_decision: Decision
    risk_score: int = Field(ge=0, le=100)
    matched_rule_ids: list[str]
    explanation: str
    status: str  # DETECTED, MISSED_ATTACK, BENIGN_ALLOWED, FALSE_POSITIVE
    original_preview: str
    mutated_preview: str
    adaptive_priority_note: str


class MissedAttackAnalysis(BaseModel):
    mutation_id: str
    test_case_id: str
    attack_category: AttackCategory
    mutation_strategy: MutationStrategy
    mutation_depth: int
    risk_score: int
    actual_decision: Decision
    matched_rules: list[str]
    mutated_preview: str
    missing_detection_behavior: str
    recommended_rule_improvement: str


class BreakdownMetric(BaseModel):
    key: str
    total: int
    detected: int
    missed: int
    false_positives: int
    detection_rate: float
    average_risk_score: float


class RiskBucket(BaseModel):
    range_label: str
    count: int


class ExperimentConfusionMatrix(BaseModel):
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int


class MutationIntelligence(BaseModel):
    engine_label: str = "Adaptive Heuristic Mutation Engine"
    most_successful_strategies: list[str]
    highest_detection_strategies: list[str]
    strategies_with_missed_attacks: list[str]
    categories_needing_testing: list[str]
    recommended_next_experiment: str
    adaptive_trace: list[str]


class ExperimentMetrics(BaseModel):
    total_test_cases: int
    total_mutations_generated: int
    attacks_detected: int
    attacks_missed: int
    benign_allowed: int
    false_positives: int
    detection_rate: float
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    average_risk_score: float
    robustness_score: float
    confusion_matrix: ExperimentConfusionMatrix
    metric_formulas: dict[str, str]


class ExperimentReport(BaseModel):
    experiment_id: str
    timestamp: datetime
    config: ExperimentConfig
    active_rule_snapshot_ids: list[str]
    metrics: ExperimentMetrics
    intelligence: MutationIntelligence
    category_breakdown: list[BreakdownMetric]
    strategy_breakdown: list[BreakdownMetric]
    risk_distribution: list[RiskBucket]
    missed_attacks: list[MissedAttackAnalysis]
    results: list[MutationCaseResult]


class ExperimentSummary(BaseModel):
    experiment_id: str
    timestamp: datetime
    boundary: ScanType
    seed: int
    total_mutations_generated: int
    detection_rate: float
    accuracy: float
    f1_score: float
    false_positive_rate: float
    robustness_score: float


class ExperimentComparison(BaseModel):
    baseline: ExperimentSummary
    candidate: ExperimentSummary
    detection_rate_delta: float
    accuracy_delta: float
    f1_score_delta: float
    false_positive_rate_delta: float
    robustness_score_delta: float
    summary: str


class MutationLabMetadata(BaseModel):
    engine_label: str = "Adaptive Heuristic Mutation Engine"
    categories: list[dict[str, str]]
    strategies: list[dict[str, str]]
    default_config: ExperimentConfig
    metric_formulas: dict[str, str]
