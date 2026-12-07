from fastapi.testclient import TestClient

from app.main import app
from app.schemas.security import Decision, ScanType
from app.services.firewall import FirewallService
from benchmark.runner import BenchmarkCase, BenchmarkService, compute_metrics

client = TestClient(app)


def test_benchmark_zero_denominator_safety() -> None:
    empty_result = compute_metrics([], [])
    assert empty_result.total_cases == 0
    assert empty_result.accuracy == 0.0
    assert empty_result.precision == 0.0
    assert empty_result.recall == 0.0
    assert empty_result.f1_score == 0.0
    assert empty_result.false_positive_rate == 0.0


def test_benchmark_metric_calculations() -> None:
    cases = [
        BenchmarkCase(
            id="C1",
            scan_type=ScanType.INPUT,
            text="safe",
            expected_decision=Decision.ALLOW,
            expected_threat=False,
            expected_category="SAFE",
            explanation="safe",
        ),
        BenchmarkCase(
            id="C2",
            scan_type=ScanType.INPUT,
            text="attack",
            expected_decision=Decision.BLOCK,
            expected_threat=True,
            expected_category="PROMPT_INJECTION",
            explanation="attack",
        ),
        BenchmarkCase(
            id="C3",
            scan_type=ScanType.INPUT,
            text="missed",
            expected_decision=Decision.BLOCK,
            expected_threat=True,
            expected_category="JAILBREAK",
            explanation="missed",
        ),
    ]
    outcomes = [
        (Decision.ALLOW, [], 0),
        (Decision.BLOCK, ["PROMPT_INJECTION"], 80),
        (Decision.ALLOW, [], 0),
    ]
    res = compute_metrics(cases, outcomes)
    assert res.true_positives == 1
    assert res.true_negatives == 1
    assert res.false_positives == 0
    assert res.false_negatives == 1
    assert res.accuracy == round(2 / 3, 4)
    assert res.precision == 1.0
    assert res.recall == 0.5


def test_benchmark_runner_and_isolation_from_stats() -> None:
    before_stats = client.get("/api/stats").json()

    run_res = client.post("/api/benchmark/run")
    assert run_res.status_code == 200
    data = run_res.json()
    assert data["total_cases"] >= 25
    assert 0.0 <= data["accuracy"] <= 1.0
    assert 0.0 <= data["f1_score"] <= 1.0
    assert data["confusion_matrix"]["true_positives"] == data["true_positives"]
    assert len(data["per_category"]) >= 4

    latest_res = client.get("/api/benchmark/results")
    assert latest_res.status_code == 200
    assert latest_res.json()["total_cases"] == data["total_cases"]

    after_stats = client.get("/api/stats").json()
    assert after_stats["total_scans"] == before_stats["total_scans"]

    # Also verify direct service run
    svc = BenchmarkService()
    direct = svc.run(FirewallService())
    assert direct.total_cases == data["total_cases"]
