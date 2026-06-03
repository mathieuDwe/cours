from fastapi.testclient import TestClient

from app.main import app


def test_health() -> None:
    app.state.skip_mongo = True
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_safety_config_exposes_phase2_disabled() -> None:
    app.state.skip_mongo = True
    with TestClient(app) as client:
        response = client.get("/api/config/safety")
    assert response.status_code == 200
    assert response.json()["phase2_auth_tests_enabled"] is False
