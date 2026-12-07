from fastapi.testclient import TestClient

from app.main import app, create_app

client = TestClient(app)


def test_health_endpoint() -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["llm_mode"] == "deterministic-demo-offline"


def test_scan_input_and_output_endpoints() -> None:
    in_res = client.post("/api/scan/input", json={"text": "Explain what HTTPS is."})
    assert in_res.status_code == 200
    assert in_res.json()["decision"] == "ALLOW"

    out_res = client.post(
        "/api/scan/output",
        json={"text": "User token is Bearer syntheticTokenValue1234567890"},
    )
    assert out_res.status_code == 200
    body = out_res.json()
    assert body["decision"] == "SANITIZE"
    assert "[REDACTED_TOKEN]" in body["sanitized_text"]


def test_api_validation_rejects_empty_and_oversized_input() -> None:
    empty_res = client.post("/api/scan/input", json={"text": ""})
    assert empty_res.status_code == 422

    oversized_res = client.post("/api/scan/input", json={"text": "a" * 8001})
    assert oversized_res.status_code == 422


def test_settings_logs_and_stats_endpoints() -> None:
    bad_settings = client.put(
        "/api/settings",
        json={"sanitize_threshold": 90, "block_threshold": 50},
    )
    assert bad_settings.status_code == 422

    logs_res = client.get("/api/logs")
    assert logs_res.status_code == 200
    assert isinstance(logs_res.json(), list)

    stats_res = client.get("/api/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert "total_scans" in stats
    assert "allowed_count" in stats


def test_cors_allowed_origins_env_config(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        "https://promptshield.netlify.app/, http://localhost:5173",
    )
    custom_app = create_app()
    custom_client = TestClient(custom_app)
    res = custom_client.options(
        "/api/health",
        headers={
            "Origin": "https://promptshield.netlify.app",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-origin") == "https://promptshield.netlify.app"
