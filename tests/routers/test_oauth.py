from collections.abc import Generator
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging import LoggingStreams
from gfmodules.logging.testing import capture_records, capture_stream
from pytest_mock import MockerFixture

from app.dependencies import (
    get_default_config,
    get_jwks_service,
    get_oauth_service,
)
from app.logging.events import Log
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


REQUESTER_HEADERS = {"x-gf-act-sub": "00000000123412340000", "x-gf-act-cn": "client.example,other.example"}
REQUESTER = {
    "certificate_organization_identifier": "00000000123412340000",
    "client_domains": "client.example,other.example",
    "client_id": "11111111-1111-1111-1111-111111111111",
    "represented_organization_identifier": "00000001000000010000",
}


def _token_request(grant_type: str) -> dict[str, str]:
    return {
        "grant_type": grant_type,
        "scope": "scope",
        "target_audience": "aud",
        "organization_external_id": REQUESTER["represented_organization_identifier"],
        "client_id": REQUESTER["client_id"],
    }


def _requester_in(message: dict[str, Any]) -> dict[str, Any]:
    return {name: message.get(name) for name in REQUESTER}


def test_the_access_record_names_who_requested_a_token_for_whom(
    test_client: TestClient, mock_client_oauth_service: MagicMock
) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(access_token="access", scope="scope")

    with capture_records() as captured:
        test_client.post("/token", data=_token_request("client_credentials"), headers=REQUESTER_HEADERS)

    [access] = captured.for_event(Log.ACCESS_REQUEST)
    assert _requester_in(access.message) == REQUESTER


def test_a_refused_token_request_names_the_requester_on_siem(test_client: TestClient) -> None:
    with capture_stream(LoggingStreams.SIEM) as siem:
        response = test_client.post("/token", data=_token_request("password"), headers=REQUESTER_HEADERS)

    assert response.json()["error"] == "invalid_grant"
    [refused] = [message for message in siem if "error_reason" in message]
    assert _requester_in(refused) == REQUESTER


def test_the_represented_organization_is_logged_cleaned_and_truncated(
    test_client: TestClient, mock_client_oauth_service: MagicMock
) -> None:
    mock_client_oauth_service.validate_and_get_token.return_value = TokenResponse(access_token="access", scope="scope")
    presented = "org\nid" + "9" * 300

    with capture_records() as captured:
        test_client.post(
            "/token",
            data={**_token_request("client_credentials"), "organization_external_id": presented},
            headers=REQUESTER_HEADERS,
        )

    [access] = captured.for_event(Log.ACCESS_REQUEST)
    assert access.message["represented_organization_identifier"] == ("orgid" + "9" * 300)[:256]


def test_a_failed_token_generation_names_the_requester_on_app_and_siem(
    test_client: TestClient, mock_client_oauth_service: MagicMock
) -> None:
    mock_client_oauth_service.validate_and_get_token.side_effect = RuntimeError("signing key unavailable")

    with capture_stream(LoggingStreams.APP) as app, capture_stream(LoggingStreams.SIEM) as siem:
        response = test_client.post("/token", data=_token_request("client_credentials"), headers=REQUESTER_HEADERS)

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"
    for stream in (app, siem):
        [failure] = [message for message in stream if message.get("exception_type") == "RuntimeError"]
        assert _requester_in(failure) == REQUESTER


def test_a_rejected_form_field_name_is_logged_cleaned_and_truncated(test_client: TestClient) -> None:
    presented = "field\x1b" + "x" * 1000

    with capture_records() as captured:
        response = test_client.post(
            "/token", data={**_token_request("client_credentials"), presented: "value"}, headers=REQUESTER_HEADERS
        )

    [rejected] = captured.for_event(Log.AUTH_INVALID_REQUEST)
    assert rejected.description == response.json()["error_description"].replace("\x1b", "")[:256]
