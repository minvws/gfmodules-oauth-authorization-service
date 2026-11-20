from collections.abc import Generator
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pytest_mock import MockerFixture

from app.dependencies import (
    get_default_config,
    get_jwks_service,
    get_oauth_service,
)
from app.models.token_response import TokenResponse
from app.services.oauth.oauth_service import OAuthService


@pytest.fixture()
def mock_jwks(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_jwks_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_client_oauth_service(
    mocker: MockerFixture,
    fastapi_app: FastAPI,
) -> Generator[MagicMock, None, None]:
    mock = mocker.MagicMock(spec=OAuthService)
    fastapi_app.dependency_overrides[get_oauth_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def management_api_enabled_config(
    fastapi_app: FastAPI,
) -> Generator[MagicMock, None, None]:
    mock_config = MagicMock()
    mock_config.management_api.enabled = True
    fastapi_app.dependency_overrides[get_default_config] = lambda: mock_config
    yield mock_config.oauth
    fastapi_app.dependency_overrides.clear()


def test_jwks(fastapi_app: FastAPI, test_client: TestClient) -> None:
    mock_jwks_service = MagicMock()
    mock_jwks_service.get_jwks.return_value = {"keys": []}
    fastapi_app.dependency_overrides[get_jwks_service] = lambda: mock_jwks_service
    response = test_client.get("/jwks.json")
    fastapi_app.dependency_overrides.clear()
    assert response.status_code == 200
    assert "keys" in response.json()
    assert mock_jwks_service.get_jwks.called
    assert isinstance(response.json()["keys"], list)


test_token_data = [
    {
        "request": {
            "target_audience": "target_audience",
            "grant_type": "password",
            "organization_external_id": "org_id",
        },
        "status_code": 400,
        "error": "invalid_request",
    },
    {
        "request": {
            "grant_type": "password",
            "scope": "test-scope",
            "organization_external_id": "org_id",
        },
        "status_code": 400,
        "error": "invalid_request",
    },
    {
        "request": {
            "target_audience": "target_audience",
            "grant_type": "password",
            "scope": "test-scope",
            "organization_external_id": "00000001000000010000",
            "client_id": "11111111-1111-1111-1111-111111111111",
        },
        "status_code": 400,
        "error": "invalid_grant",
    },
]


@pytest.mark.parametrize("test_token_data", test_token_data)
def test_token_errors(test_client: TestClient, test_token_data: dict[str, Any]) -> None:
    response = test_client.post(
        "/token",
        data=test_token_data["request"],
        headers={
            "x-gf-act-sub": "00000000123412340000",
            "x-gf-act-cn": "test-client-common-name",
        },
    )
    assert response.status_code == test_token_data["status_code"]
    assert response.json()["error"] == test_token_data["error"]
    assert isinstance(response.json()["error_description"], str)
    assert "details" not in response.json()


def test_token_generate_error(
    test_client: TestClient,
    mock_client_oauth_service: MagicMock,
) -> None:
    mock_client_oauth_service.validate_and_get_token.side_effect = Exception("generate error")

    response = test_client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "scope": "scope",
            "target_audience": "aud",
            "organization_external_id": "00000001000000010000",
            "client_id": "11111111-1111-1111-1111-111111111111",
        },
        headers={
            "x-gf-act-sub": "00000000123412340000",
            "x-gf-act-cn": "test-client-common-name",
        },
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


def test_token_client_credentials_missing_headers(
    test_client: TestClient, mock_client_oauth_service: MagicMock
) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(
        access_token="access",
        scope="scope",
    )

    response = test_client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "scope": "scope",
            "target_audience": "aud",
            "org_id": "org_id",
        },
    )

    assert response.status_code == 401
    assert response.json() == {"error": "invalid_client", "error_description": "Unauthorized request"}
    mock_client_oauth_service.validate_and_get_token.assert_not_called()


def test_token_client_credentials_invalid_headers(
    test_client: TestClient, mock_client_oauth_service: MagicMock
) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(
        access_token="access",
        scope="scope",
    )

    response = test_client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "scope": "scope",
            "target_audience": "aud",
        },
        headers={
            "x-gf-act-sub": "000000INVALID",
            "x-gf-act-cn": "test-client-common-name",
        },
    )

    assert response.status_code == 401
    assert response.json() == {"error": "invalid_client", "error_description": "Unauthorized request"}
    assert "000000INVALID" not in response.text
    mock_client_oauth_service.validate_and_get_token.assert_not_called()


@pytest.mark.parametrize(
    "request_headers",
    [
        pytest.param({"x-gf-act-sub": "00000000123412340000"}, id="missing-common-name"),
        pytest.param({"x-gf-act-cn": "test-client-common-name"}, id="missing-organization"),
        pytest.param(
            {"x-gf-act-sub": "00000000123412340000", "x-gf-act-cn": "ok-domain,bad domain"},
            id="invalid-common-name",
        ),
    ],
)
def test_token_client_credentials_incomplete_gateway_headers(
    test_client: TestClient, mock_client_oauth_service: MagicMock, request_headers: dict[str, str]
) -> None:
    response = test_client.post(
        "/token",
        data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
        headers=request_headers,
    )

    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
    mock_client_oauth_service.validate_and_get_token.assert_not_called()


def test_token_client_credentials_success(test_client: TestClient, mock_client_oauth_service: MagicMock) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(
        access_token="access",
        scope="scope",
    )

    response = test_client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "scope": "scope",
            "target_audience": "aud",
            "organization_external_id": "00000001000000010000",
            "client_id": "11111111-1111-1111-1111-111111111111",
        },
        headers={
            "x-gf-act-sub": "00000000123412340000",
            "x-gf-act-cn": "test-client-common-name",
        },
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "access"


def test_token_rejects_unknown_form_fields(test_client: TestClient, mock_client_oauth_service: MagicMock) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(
        access_token="access",
        scope="scope",
    )

    response = test_client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "scope": "scope",
            "target_audience": "aud",
            "organization_external_id": "00000001000000010000",
            "client_id": "11111111-1111-1111-1111-111111111111",
            # Not configured in token_request_additional_context_keys; must never reach the token
            "sub": "someone-else",
            "certificate_organization_identifier": "00000009999999990000",
        },
        headers={
            "x-gf-act-sub": "00000000123412340000",
            "x-gf-act-cn": "test-client-common-name",
        },
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert "sub not allowed" in response.json()["error_description"]
    assert "certificate_organization_identifier not allowed" in response.json()["error_description"]
    mock_client_oauth_service.validate_and_get_token.assert_not_called()


def test_invalid_gateway_headers_log_only_header_names(test_client: TestClient) -> None:
    from gfmodules.logging.testing import capture_records

    from app.logging.events import Log

    marker = "INJECTED-MARKER fake log line"
    with capture_records("app.application") as captured:
        test_client.post(
            "/token",
            data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
            headers={"x-gf-act-sub": marker},
        )

    records = [r for r in captured.entries if r.event_id == Log.GATEWAY_HEADERS_INVALID.event_id]
    assert len(records) == 1
    assert records[0].message["invalid_headers"] == ["x-gf-act-sub", "x-gf-act-cn"]
    for record in captured.entries:
        assert "INJECTED-MARKER" not in repr(vars(record))
