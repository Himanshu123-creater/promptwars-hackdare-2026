from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse

from app.mutation_lab import mutation_lab_service
from app.schemas.mutation_lab import (
    ExperimentComparison,
    ExperimentConfig,
    ExperimentReport,
    ExperimentSummary,
    MutationLabMetadata,
)
from app.schemas.rule_validation import (
    ActivateRuleRequest,
    ActiveRuleInfo,
    ApproveRuleRequest,
    RuleProposal,
    RuleProposalCreate,
)
from app.schemas.security import (
    Decision,
    HealthResponse,
    LogEntry,
    ScanRequest,
    ScanResponse,
    ScanType,
    SecuritySettings,
    SettingsUpdateRequest,
    StatsResponse,
)
from app.services.firewall import firewall_service
from app.services.rule_lifecycle import rule_lifecycle_service
from benchmark.runner import BenchmarkResult, benchmark_service

router = APIRouter(prefix="/api", tags=["PromptShield"])


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    return HealthResponse(
        status="ok",
        service="PromptShield AI Security Firewall",
        version="1.0.0",
        timestamp=datetime.now(timezone.utc),
        llm_mode="deterministic-demo-offline",
    )


@router.post("/scan/input", response_model=ScanResponse)
def scan_input(request: ScanRequest) -> ScanResponse:
    try:
        return firewall_service.scan_input(
            request.text,
            include_demo_response=request.include_demo_response,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/scan/output", response_model=ScanResponse)
def scan_output(request: ScanRequest) -> ScanResponse:
    try:
        return firewall_service.scan_output(request.text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/logs", response_model=list[LogEntry])
def get_logs(
    decision: Optional[Decision] = Query(default=None),
    scan_type: Optional[ScanType] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[LogEntry]:
    return firewall_service.get_logs(
        decision=decision,
        scan_type=scan_type,
        search=search,
        limit=limit,
    )


@router.get("/stats", response_model=StatsResponse)
def get_stats() -> StatsResponse:
    return firewall_service.get_stats()


@router.get("/settings", response_model=SecuritySettings)
def get_settings() -> SecuritySettings:
    return firewall_service.get_settings()


@router.put("/settings", response_model=SecuritySettings)
def update_settings(patch: SettingsUpdateRequest) -> SecuritySettings:
    try:
        return firewall_service.update_settings(patch)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/settings/reset", response_model=SecuritySettings)
def reset_settings() -> SecuritySettings:
    return firewall_service.reset_settings()


@router.post("/benchmark/run", response_model=BenchmarkResult)
def run_benchmark() -> BenchmarkResult:
    return benchmark_service.run(firewall_service)


@router.get("/benchmark/results", response_model=Optional[BenchmarkResult])
def get_benchmark_results() -> Optional[BenchmarkResult]:
    return benchmark_service.get_latest()


@router.get("/mutation-lab/metadata", response_model=MutationLabMetadata)
def get_mutation_lab_metadata() -> MutationLabMetadata:
    return mutation_lab_service.get_metadata()


@router.post("/mutation-lab/experiments/run", response_model=ExperimentReport)
def run_mutation_experiment(config: ExperimentConfig) -> ExperimentReport:
    try:
        return mutation_lab_service.run_experiment(config, firewall_service)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/mutation-lab/experiments", response_model=list[ExperimentSummary])
def list_mutation_experiments() -> list[ExperimentSummary]:
    return mutation_lab_service.list_experiments()


@router.get("/mutation-lab/experiments/compare", response_model=ExperimentComparison)
def compare_mutation_experiments(
    baseline_id: str = Query(...),
    candidate_id: str = Query(...),
) -> ExperimentComparison:
    try:
        return mutation_lab_service.compare_experiments(baseline_id, candidate_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/mutation-lab/experiments/{experiment_id}", response_model=ExperimentReport)
def get_mutation_experiment(experiment_id: str) -> ExperimentReport:
    report = mutation_lab_service.get_experiment(experiment_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Experiment '{experiment_id}' not found.")
    return report


@router.post("/mutation-lab/experiments/{experiment_id}/rerun", response_model=ExperimentReport)
def rerun_mutation_experiment(experiment_id: str) -> ExperimentReport:
    try:
        return mutation_lab_service.rerun_experiment(experiment_id, firewall_service)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/mutation-lab/experiments/{experiment_id}/export")
def export_mutation_experiment(
    experiment_id: str,
    format: str = Query(default="json", pattern="^(json|csv)$"),
) -> PlainTextResponse:
    try:
        content, media_type = mutation_lab_service.export_experiment(experiment_id, format)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    ext = "csv" if format == "csv" else "json"
    return PlainTextResponse(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="promptshield-{experiment_id}.{ext}"'
        },
    )


@router.get("/rules/active", response_model=list[ActiveRuleInfo])
def list_active_rules() -> list[ActiveRuleInfo]:
    return rule_lifecycle_service.list_active_rules(firewall_service)


@router.get("/rules/proposals", response_model=list[RuleProposal])
def list_rule_proposals() -> list[RuleProposal]:
    return rule_lifecycle_service.list_proposals()


@router.post("/rules/proposals", response_model=RuleProposal)
def create_rule_proposal(payload: RuleProposalCreate) -> RuleProposal:
    try:
        return rule_lifecycle_service.create_proposal(payload, firewall_service)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/rules/proposals/{proposal_id}/validate", response_model=RuleProposal)
def validate_rule_proposal(proposal_id: str) -> RuleProposal:
    try:
        return rule_lifecycle_service.validate_proposal(proposal_id, firewall_service)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/rules/proposals/{proposal_id}/approve", response_model=RuleProposal)
def approve_rule_proposal(proposal_id: str, body: ApproveRuleRequest) -> RuleProposal:
    try:
        return rule_lifecycle_service.approve_proposal(
            proposal_id, body.approved_by, body.confirm_approval
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/rules/proposals/{proposal_id}/activate", response_model=RuleProposal)
def activate_rule_proposal(proposal_id: str, body: ActivateRuleRequest) -> RuleProposal:
    try:
        return rule_lifecycle_service.activate_proposal(
            proposal_id, body.confirm_activation, firewall_service
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
