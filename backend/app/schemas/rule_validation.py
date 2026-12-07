from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from app.schemas.security import ScanType, Severity, ThreatCategory


class RuleStatus(str, Enum):
    PROPOSED = "PROPOSED"
    TESTING = "TESTING"
    VALIDATED = "VALIDATED"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"


class ActiveRuleInfo(BaseModel):
    rule_id: str
    boundary: ScanType
    category: ThreatCategory
    description: str
    severity: Severity
    weight: int
    explanation: str
    is_custom: bool = False


class RuleProposalCreate(BaseModel):
    rule_id: str = Field(..., min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    boundary: ScanType = ScanType.INPUT
    category: ThreatCategory
    description: str = Field(..., min_length=5, max_length=200)
    severity: Severity = Severity.HIGH
    pattern: str = Field(..., min_length=2, max_length=500)
    explanation: str = Field(..., min_length=5, max_length=400)
    source_mutation_id: Optional[str] = None
    target_sample_text: Optional[str] = Field(default=None, max_length=2000)


class RuleValidationReport(BaseModel):
    tested_at: datetime
    passed: bool
    benign_cases_tested: int
    benign_false_positives: int
    benchmark_cases_tested: int
    benchmark_accuracy: float
    rt027_preserved: bool
    catches_target_sample: Optional[bool] = None
    notes: list[str]


class RuleProposal(BaseModel):
    proposal_id: str
    rule_id: str
    boundary: ScanType
    category: ThreatCategory
    description: str
    severity: Severity
    pattern: str
    explanation: str
    status: RuleStatus
    created_at: datetime
    updated_at: datetime
    source_mutation_id: Optional[str] = None
    target_sample_text: Optional[str] = None
    validation_report: Optional[RuleValidationReport] = None
    approved_by: Optional[str] = None


class ApproveRuleRequest(BaseModel):
    approved_by: str = Field(..., min_length=2, max_length=80)
    confirm_approval: bool = True


class ActivateRuleRequest(BaseModel):
    confirm_activation: bool = True
