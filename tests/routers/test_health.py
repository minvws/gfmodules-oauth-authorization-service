from unittest.mock import MagicMock

from fastapi import FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging.testing import capture_records

from app.dependencies import get_management_api_service
from app.logging.events import Log


def _override_management_api(app: FastAPI, error: str | None) -> None:
    service = MagicMock()
    service.health_error.return_value = error
    app.dependency_overrides[get_management_api_service] = lambda: service


def test_healthy(fastapi_app: FastAPI, test_client: TestClient) -> None:
    _override_management_api(fastapi_app, error=None)
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "components": {"management_api": "ok"}}


def test_unhealthy(fastapi_app: FastAPI, test_client: TestClient) -> None:
    _override_management_api(fastapi_app, error="management-api returned status 503")

    with capture_records() as captured:
        response = test_client.get("/health")

    assert response.status_code == 503
    assert response.json() == {"status": "error", "components": {"management_api": "error"}}
    [unhealthy] = captured.for_event(Log.HEALTH_UNHEALTHY)
    assert unhealthy.message["component"] == "management_api"
    assert unhealthy.message["error_detail"] == "management-api returned status 503"
