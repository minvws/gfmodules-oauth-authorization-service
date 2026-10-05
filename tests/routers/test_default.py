from typing import Any
from unittest.mock import mock_open, patch

from fastapi.testclient import TestClient

from app.config import get_config
from app.features import enabled_features


def version_file() -> str:
    return """
    {
        "version": "1.0.0",
        "git_ref": "abc123def"
    }
    """


@patch("builtins.open", new_callable=mock_open, read_data=version_file())
def test_index(mock_open: Any, test_client: TestClient) -> None:
    response = test_client.get("/")
    assert response.status_code == 200
    assert "GFModules OAuth2 Service" in response.text
    assert "Version:" in response.text
    assert "Commit:" in response.text


@patch("builtins.open")
def test_no_version_present(mock_open: Any, test_client: TestClient) -> None:
    mock_open.side_effect = FileNotFoundError("Version file not found")
    response = test_client.get("/")
    assert response.status_code == 200
    assert "No version information found" in response.text


@patch("builtins.open", new_callable=mock_open, read_data=version_file())
def test_version_json(mock_open: Any, test_client: TestClient) -> None:
    response = test_client.get("/version.json")
    assert response.status_code == 200
    features = [feature.model_dump() for feature in enabled_features(get_config())]
    assert response.json() == {"version": "1.0.0", "git_ref": "abc123def", "features": features}


@patch("builtins.open")
def test_version_json_not_found(mock_open: Any, test_client: TestClient) -> None:
    mock_open.side_effect = FileNotFoundError("Version file not found")
    response = test_client.get("/version.json")
    assert response.status_code == 404
    assert response.text == ""


@patch("builtins.open", new_callable=mock_open, read_data="not json")
def test_version_json_invalid(mock_open: Any, test_client: TestClient) -> None:
    response = test_client.get("/version.json")
    assert response.status_code == 404
