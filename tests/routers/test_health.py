from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient


def test_healthy(test_client: TestClient) -> None:
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "components": {"database": "ok"}}


@patch("app.db.db.Database.is_healthy")
def test_unhealthy(mock_is_healthy: Any, test_client: TestClient) -> None:
    mock_is_healthy.return_value = False
    response = test_client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"status": "error", "components": {"database": "error"}}
