from collections.abc import Generator
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.dependencies import (
    get_client_credentials_grant_service,
    get_default_config,
    get_jwks_service,
    get_refresh_token_grant_service,
)
from app.models.oin import OinNumber
from app.models.token_grants import TokenResult
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.oauth_grants.client_credential_service import ClientCredentialsGrantService
from app.services.oauth_grants.refresh_grant_service import RefreshTokenGrantService

_OIN = OinNumber("00000001000000000001")


@pytest.fixture()
def mock_jwks(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_jwks_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_refresh_grant(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock(spec=RefreshTokenGrantService)
    fastapi_app.dependency_overrides[get_refresh_token_grant_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_client_credentials_grant(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock(spec=ClientCredentialsGrantService)
    fastapi_app.dependency_overrides[get_client_credentials_grant_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def oin_enabled_config(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock_config = MagicMock()
    mock_config.oauth.oin_enabled = True
    mock_config.oauth.ldn_uzi_enabled = False
    fastapi_app.dependency_overrides[get_default_config] = lambda: mock_config
    yield mock_config.oauth
    fastapi_app.dependency_overrides.clear()


def test_jwks(fastapi_app: FastAPI, test_client: TestClient) -> None:
    mock_jwks_service = MagicMock()
    mock_jwks_service.get_jwks.return_value = {"keys": []}
    fastapi_app.dependency_overrides[get_jwks_service] = lambda: mock_jwks_service
    response = test_client.get("/oauth/jwks.json")
    fastapi_app.dependency_overrides.clear()
    assert response.status_code == 200
    assert "keys" in response.json()
    assert mock_jwks_service.get_jwks.called
    assert isinstance(response.json()["keys"], list)


def test_token_unsupported_grant_type(
    test_client: TestClient,
) -> None:
    response = test_client.post("/oauth/token", data={"grant_type": "password"})
    assert response.status_code == 422
    assert any(e["loc"][-1] == "grant_type" for e in response.json()["detail"])


def test_token_refresh_token_invalid(
    test_client: TestClient,
    mock_refresh_grant: MagicMock,
) -> None:
    mock_refresh_grant.process.side_effect = OAuthInvalidClientError("The refresh token is invalid or expired.")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"


def test_token_refresh_token_generate_error(
    test_client: TestClient,
    mock_refresh_grant: MagicMock,
) -> None:
    mock_refresh_grant.process.side_effect = Exception("generate failed")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


def test_token_refresh_token_success(
    test_client: TestClient,
    mock_refresh_grant: MagicMock,
) -> None:
    mock_refresh_grant.process.return_value = TokenResult(
        access_token="new_access",
        refresh_token="new_refresh",
        scope="test_scope",
        ura_number="12345",
    )

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "new_access"
    assert response.json()["refresh_token"] == "new_refresh"


def test_token_client_credentials_unknown_cert(
    test_client: TestClient,
) -> None:
    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})
    assert response.status_code == 401
    assert "Unknown client certificate authority" in response.json()["error_description"]


def test_token_client_credentials_ldn_invalid_assertion_type(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "Missing or unsupported client_assertion_type."
    )

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_assertion_type": "wrong_type"},
    )

    assert response.status_code == 401
    assert "unsupported client_assertion_type" in response.json()["error_description"]


def test_token_client_credentials_ldn_missing_assertion(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "Missing or unsupported client_assertion."
    )

    response = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        },
    )

    assert response.status_code == 401
    assert "unsupported client_assertion" in response.json()["error_description"]


def test_token_client_credentials_ldn_invalid_jwt(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "OAuth validation failed for LDN certificate."
    )

    response = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": "dummy",
        },
    )

    assert response.status_code == 401
    assert "OAuth validation failed" in response.json()["error_description"]


def test_token_client_credentials_ldn_generate_error(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = Exception("generate error")

    response = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": "dummy",
        },
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


def test_token_client_credentials_ldn_success(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.return_value = TokenResult(
        access_token="access_token",
        refresh_token="refresh_token",
        scope="test_scope",
        ura_number="123456",
    )

    response = test_client.post(
        "/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": "dummy_assertion",
        },
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "access_token"
    assert response.json()["refresh_token"] == "refresh_token"


def test_token_client_credentials_uzi_missing_cert(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "Failed to extract UZI server certificate from request."
    )

    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 401
    assert "extract UZI server certificate" in response.json()["error_description"]


def test_token_client_credentials_uzi_missing_scope(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "Scope is required for UZI server certificates."
    )

    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 401
    assert "Scope is required" in response.json()["error_description"]


def test_token_client_credentials_uzi_missing_audience(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(
        "Target audience is required for UZI server certificates."
    )

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope"},
    )

    assert response.status_code == 401
    assert "Target audience is required" in response.json()["error_description"]


def test_token_client_credentials_uzi_invalid_scope(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError("Scope not recognized")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "bad_scope", "target_audience": "aud"},
    )

    assert response.status_code == 401
    assert "Scope not recognized" in response.json()["error_description"]


def test_token_client_credentials_uzi_generate_error(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.side_effect = Exception("generate error")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


def test_token_client_credentials_uzi_success(
    test_client: TestClient,
    mock_client_credentials_grant: MagicMock,
) -> None:
    mock_client_credentials_grant.process.return_value = TokenResult(
        access_token="uzi_access",
        refresh_token="uzi_refresh",
        scope="scope",
        ura_number="12345",
    )

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "uzi_access"
    assert response.json()["refresh_token"] == "uzi_refresh"


def test_token_refresh_token_oin_error(test_client, mock_refresh_grant):
    mock_refresh_grant.process.side_effect = OAuthInvalidClientError("OIN mismatch.")
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"
    assert "OIN mismatch" in r.json()["error_description"]


def test_token_refresh_token_oin_success(test_client, mock_refresh_grant):
    mock_refresh_grant.process.return_value = TokenResult(
        access_token="acc",
        refresh_token="ref",
        scope="s",
        ura_number="1",
    )
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 200 and r.json()["access_token"] == "acc"


def test_token_refresh_token_delete_failure(test_client, mock_refresh_grant):
    mock_refresh_grant.process.return_value = TokenResult(
        access_token="acc",
        refresh_token="ref",
        scope="s",
        ura_number="1",
    )
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 200


@pytest.mark.parametrize(
    "msg",
    [
        "Failed to extract OIN certificate",
        "Scope is required",
        "Scope not recognized",
        "oin_number is required",
        "OIN number or Source-ID not recognized",
    ],
)
def test_token_client_credentials_oin_errors(test_client, mock_client_credentials_grant, msg):
    mock_client_credentials_grant.process.side_effect = OAuthInvalidClientError(msg)
    r = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})
    assert r.status_code == 401 and msg in r.json()["error_description"]


def test_token_client_credentials_oin_success(test_client, mock_client_credentials_grant):
    mock_client_credentials_grant.process.return_value = TokenResult(
        access_token="acc",
        refresh_token="ref",
        scope="scope",
        ura_number=str(_OIN),
    )
    r = test_client.post("/oauth/token", data={"grant_type": "client_credentials", "scope": "scope"})
    assert r.status_code == 200 and r.json()["access_token"] == "acc"
