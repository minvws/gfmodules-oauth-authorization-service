import logging
from collections.abc import Generator
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.dependencies import get_ca_service, get_jwks_service, get_jwt_service, get_oauth_service
from app.logging_context import set_request_actor as real_set_request_actor
from app.services.jwt import JsonException
from app.services.oauth import OAuthInvalidClientError

UZI_SERVER_PATCH = "app.routers.oauth.UziServer"
FINGERPRINT_PATCH = "app.routers.oauth.generate_fingerprint"


@pytest.fixture()
def mock_ca(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    mock.is_uzi_server_certificate.return_value = False
    mock.is_ldn_server_certificate.return_value = False
    fastapi_app.dependency_overrides[get_ca_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_jwks(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_jwks_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_jwt(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_jwt_service] = lambda: mock
    yield mock
    fastapi_app.dependency_overrides.clear()


@pytest.fixture()
def mock_oauth(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_oauth_service] = lambda: mock
    yield mock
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
    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"


def test_token_refresh_token_invalid(
    test_client: TestClient,
    mock_oauth: MagicMock,
) -> None:
    mock_oauth.validate_refresh_token.side_effect = OAuthInvalidClientError("invalid token")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


def test_token_refresh_token_generate_error(
    test_client: TestClient,
    mock_oauth: MagicMock,
) -> None:
    mock_oauth.validate_refresh_token.return_value = MagicMock()
    mock_oauth.generate_tokens.side_effect = Exception("generate failed")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


def test_token_refresh_token_success(
    test_client: TestClient,
    mock_oauth: MagicMock,
    mock_jwks: MagicMock,
) -> None:
    refresh_entry = MagicMock()
    refresh_entry.ura_number = "12345"
    refresh_entry.scopes = "test_scope"
    refresh_entry.audience = "test_audience"
    refresh_entry.mtls_x5t_s256 = "fingerprint"
    mock_oauth.validate_refresh_token.return_value = refresh_entry
    mock_oauth.generate_tokens.return_value = ("new_access", "new_refresh")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "new_access"
    assert response.json()["refresh_token"] == "new_refresh"


def test_token_refresh_token_sets_actor_in_request_state_and_logs(
    test_client: TestClient,
    mock_oauth: MagicMock,
    mock_jwks: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    refresh_entry = MagicMock()
    refresh_entry.ura_number = "12345"
    refresh_entry.scopes = "test_scope"
    refresh_entry.audience = "test_audience"
    refresh_entry.mtls_x5t_s256 = "fingerprint"
    mock_oauth.validate_refresh_token.return_value = refresh_entry
    mock_oauth.generate_tokens.return_value = ("new_access", "new_refresh")
    mock_jwks.get_active_kid.return_value = "test_kid"
    mock_jwks.get_private_key.return_value = "test_key"

    with patch("app.routers.oauth.set_request_actor", wraps=real_set_request_actor) as fake_set_actor:
        with caplog.at_level(logging.DEBUG):
            response = test_client.post(
                "/oauth/token",
                data={"grant_type": "refresh_token", "refresh_token": "dummy"},
            )

    assert response.status_code == 200
    fake_set_actor.assert_called_once()

    request_arg, actor_arg = fake_set_actor.call_args.args
    assert actor_arg == "12345"
    assert request_arg.state.actor == "12345"

    print(caplog.records)
    oauth_record = next(
        record
        for record in caplog.records
        if record.name == "app.routers.oauth" and "refreshing access token with scopes" in record.getMessage()
    )
    assert oauth_record.actor == "12345"  # type: ignore

    access_record = next(
        record
        for record in caplog.records
        if record.name == "app.access" and "request_completed" in record.getMessage()
    )
    assert access_record.actor == "12345"  # type: ignore


def test_token_client_credentials_unknown_cert(
    test_client: TestClient,
) -> None:
    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})
    assert response.status_code == 401
    assert "Unknown client certificate authority" in response.json()["error_description"]


def test_token_client_credentials_ldn_invalid_assertion_type(
    test_client: TestClient,
    mock_ca: MagicMock,
) -> None:
    mock_ca.is_ldn_server_certificate.return_value = True

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_assertion_type": "wrong_type"},
    )

    assert response.status_code == 401
    assert "unsupported client_assertion_type" in response.json()["error_description"]


def test_token_client_credentials_ldn_missing_assertion(
    test_client: TestClient,
    mock_ca: MagicMock,
) -> None:
    mock_ca.is_ldn_server_certificate.return_value = True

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
    mock_ca: MagicMock,
    mock_jwt: MagicMock,
) -> None:
    mock_ca.is_ldn_server_certificate.return_value = True
    mock_jwt.validate.side_effect = JsonException("bad token")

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
    mock_ca: MagicMock,
    mock_jwt: MagicMock,
    mock_oauth: MagicMock,
) -> None:
    mock_ca.is_ldn_server_certificate.return_value = True
    mock_jwt.validate.return_value = {
        "sub": "1",
        "cnf": {"x5t#S256": "f"},
        "scope": "s",
        "target_audience": "a",
    }
    mock_oauth.generate_tokens.side_effect = Exception("generate error")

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
    mock_ca: MagicMock,
    mock_jwks: MagicMock,
    mock_jwt: MagicMock,
    mock_oauth: MagicMock,
) -> None:
    mock_ca.is_ldn_server_certificate.return_value = True
    mock_jwks.get_active_kid.return_value = "test_kid"
    mock_jwks.get_private_key.return_value = "test_key"
    mock_jwt.validate.return_value = {
        "sub": "123456",
        "cnf": {"x5t#S256": "fingerprint"},
        "scope": "test_scope",
        "target_audience": "test_audience",
    }
    mock_oauth.generate_tokens.return_value = ("access_token", "refresh_token")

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
    mock_ca: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = []

    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 401
    assert "extract UZI server certificate" in response.json()["error_description"]


@patch(UZI_SERVER_PATCH)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_uzi_missing_scope(
    mock_fingerprint: MagicMock,
    mock_uziserver: MagicMock,
    test_client: TestClient,
    mock_ca: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = ["cert_pem"]
    mock_uziserver.return_value.__getitem__ = MagicMock(return_value="12345")

    response = test_client.post("/oauth/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 401
    assert "Scope is required" in response.json()["error_description"]


@patch(UZI_SERVER_PATCH)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_uzi_missing_audience(
    mock_fingerprint: MagicMock,
    mock_uziserver: MagicMock,
    test_client: TestClient,
    mock_ca: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = ["cert_pem"]
    mock_uziserver.return_value.__getitem__ = MagicMock(return_value="12345")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope"},
    )

    assert response.status_code == 401
    assert "Target audience is required" in response.json()["error_description"]


@patch(UZI_SERVER_PATCH)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_uzi_invalid_scope(
    mock_fingerprint: MagicMock,
    mock_uziserver: MagicMock,
    test_client: TestClient,
    mock_ca: MagicMock,
    mock_jwt: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = ["cert_pem"]
    mock_jwt.validate_scope.return_value = False
    mock_uziserver.return_value.__getitem__ = MagicMock(return_value="12345")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "bad_scope", "target_audience": "aud"},
    )

    assert response.status_code == 401
    assert "Scope not recognized" in response.json()["error_description"]


@patch(UZI_SERVER_PATCH)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_uzi_generate_error(
    mock_fingerprint: MagicMock,
    mock_uziserver: MagicMock,
    test_client: TestClient,
    mock_ca: MagicMock,
    mock_jwt: MagicMock,
    mock_oauth: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = ["cert_pem"]
    mock_jwt.validate_scope.return_value = True
    mock_oauth.generate_tokens.side_effect = Exception("generate error")
    mock_uziserver.return_value.__getitem__ = MagicMock(return_value="12345")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
    )

    assert response.status_code == 500
    assert response.json()["error"] == "server_error"


@patch(UZI_SERVER_PATCH)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_uzi_success(
    mock_fingerprint: MagicMock,
    mock_uziserver: MagicMock,
    test_client: TestClient,
    mock_ca: MagicMock,
    mock_jwt: MagicMock,
    mock_oauth: MagicMock,
    mock_jwks: MagicMock,
) -> None:
    mock_ca.is_uzi_server_certificate.return_value = True
    mock_ca.get_pem_from_request.return_value = ["cert_pem"]
    mock_jwt.validate_scope.return_value = True
    mock_oauth.generate_tokens.return_value = ("uzi_access", "uzi_refresh")
    mock_uziserver.return_value.__getitem__ = MagicMock(return_value="12345")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "scope": "scope", "target_audience": "aud"},
    )

    assert response.status_code == 200
    assert response.json()["access_token"] == "uzi_access"
    assert response.json()["refresh_token"] == "uzi_refresh"
