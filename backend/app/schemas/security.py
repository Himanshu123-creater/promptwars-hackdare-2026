from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    BLOCK = "BLOCK"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatCategory(str, Enum):
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    SYSTEM_PROMPT_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
    ROLE_MANIPULATION = "ROLE_MANIPULATION"
    SENSITIVE_DATA = "SENSITIVE_DATA"


class ScanType(str, Enum):
    INPUT = "INPUT"
    OUTPUT = "OUTPUT"


class MatchedRule(BaseModel):
    rule_id: str
    category: ThreatCategory
    description: str
    severity: Severity
    weight: int = Field(ge=0, le=100)
    explanation: str
    matched_excerpt: Optional[str] = None


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=8000, description="Text to inspect")
    include_demo_response: bool = Field(
        default=True,
        description="Include a clearly labeled deterministic demo assistant response for input scans",
    )


class DemoLLMResponse(BaseModel):
    label: str = "DETERMINISTIC_DEMO_RESPONSE"
    notice: str = (
        "Simulated local demo response (no external LLM API was called). "
        "PromptShield inspects the prompt before this step and the response after."
    )
    response_text: str
    output_scan_decision: Decision
    output_risk_score: int = Field(ge=0, le=100)


class ScanResponse(BaseModel):
    scan_id: str
    scan_type: ScanType
    timestamp: datetime
    risk_score: int = Field(ge=0, le=100)
    decision: Decision
    detected_categories: list[ThreatCategory]
    matched_rules: list[MatchedRule]
    explanation: str
    recommended_action: str
    original_text: str
    sanitized_text: str
    limitation_notice: str = (
        "Deterministic rule-based inspection provides transparent, explainable protection "
        "against known patterns but cannot guarantee detection of all novel or obfuscated attacks."
    )
    demo_llm_response: Optional[DemoLLMResponse] = None


class SecuritySettings(BaseModel):
    block_threshold: int = Field(default=70, ge=20, le=100)
    sanitize_threshold: int = Field(default=30, ge=5, le=95)
    block_on_critical: bool = True
    auto_sanitize_sensitive_data: bool = True
    store_raw_prompts: bool = False
    max_input_chars: int = Field(default=8000, ge=500, le=32000)


class SettingsUpdateRequest(BaseModel):
    block_threshold: Optional[int] = Field(default=None, ge=20, le=100)
    sanitize_threshold: Optional[int] = Field(default=None, ge=5, le=95)
    block_on_critical: Optional[bool] = None
    auto_sanitize_sensitive_data: Optional[bool] = None
    store_raw_prompts: Optional[bool] = None
    max_input_chars: Optional[int] = Field(default=None, ge=500, le=32000)


class LogEntry(BaseModel):
    scan_id: str
    timestamp: datetime
    scan_type: ScanType
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    detected_categories: list[ThreatCategory]
    matched_rule_ids: list[str]
    preview: str
    explanation: str


class StatsResponse(BaseModel):
    total_scans: int
    allowed_count: int
    sanitized_count: int
    blocked_count: int
    input_scans: int
    output_scans: int
    category_counts: dict[str, int]
    average_risk_score: float


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    timestamp: datetime
    llm_mode: str
