from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.dependencies import get_management_api_service


def _override_management_api(app: FastAPI, healthy: bool) -> None:
    service = MagicMock()
    service.is_healthy.return_value = healthy
    app.dependency_overrides[get_management_api_service] = lambda: service


def test_healthy(fastapi_app: FastAPI, test_client: TestClient) -> None:
    _override_management_api(fastapi_app, healthy=True)
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "components": {"management_api": "ok"}}


def test_unhealthy(fastapi_app: FastAPI, test_client: TestClient) -> None:
    _override_management_api(fastapi_app, healthy=False)
    response = test_client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "error", "components": {"management_api": "error"}}
