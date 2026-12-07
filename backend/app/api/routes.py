from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Query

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
