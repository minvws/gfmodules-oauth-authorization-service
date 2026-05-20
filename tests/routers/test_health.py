import pytest
from fastapi.testclient import TestClient

import app.routers.health as health_router


def test_healthy(test_client: TestClient) -> None:
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "components": {}}


def test_unhealthy(monkeypatch: pytest.MonkeyPatch, test_client: TestClient) -> None:
    monkeypatch.setattr(health_router, "ok_or_error", lambda _value: "error")
    response = test_client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "error", "components": {}}
