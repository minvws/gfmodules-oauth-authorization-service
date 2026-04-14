from collections.abc import Generator
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.dependencies import (
    get_ca_service,
    get_default_config,
    get_jwks_service,
    get_jwt_service,
    get_oauth_service,
    get_oin_service,
)
from app.models.oin import OinNumber
from app.models.token_grants import ExtraClaims
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError, OinValidationError
from app.services.jwt import JsonException

UZI_SERVER_PATCH = "app.services.oauth_grants.client_credential_service.UziServer"
FINGERPRINT_PATCH = "app.services.oauth_grants.client_credential_service.generate_fingerprint"
_OIN = OinNumber("00000001000000000001")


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


@pytest.fixture()
def mock_oin(fastapi_app: FastAPI) -> Generator[MagicMock, None, None]:
    mock = MagicMock()
    fastapi_app.dependency_overrides[get_oin_service] = lambda: mock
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
    mock_oauth: MagicMock,
) -> None:
    mock_oauth.validate_refresh_token.side_effect = OAuthInvalidClientError("invalid token")

    response = test_client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": "dummy"},
    )

    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"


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
    refresh_entry.extra_claims = {"source_id": "source", "authorized_role": "role"}
    mock_oauth.validate_refresh_token.return_value = refresh_entry
    mock_oauth.generate_tokens.return_value = ("new_access", "new_refresh")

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
    mock_fingerprint.return_value = "fp"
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


def test_token_refresh_token_oin_error(test_client, mock_oin, mock_oauth):
    mock_oauth.validate_refresh_token.return_value = MagicMock()
    mock_oin.validate_refresh_oin.side_effect = OinValidationError("OIN mismatch.")
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"
    assert "OIN mismatch" in r.json()["error_description"]


def test_token_refresh_token_oin_success(test_client, mock_oin, mock_oauth, mock_jwks):
    mock_oin.validate_refresh_oin.return_value = _OIN
    entry = MagicMock(
        ura_number="1",
        scopes="s",
        audience="a",
        mtls_x5t_s256="fp",
        extra_claims={"source_id": "source", "authorized_role": "role"},
    )
    mock_oauth.validate_refresh_token.return_value = entry
    mock_oauth.generate_tokens.return_value = ("acc", "ref")
    mock_jwks.get_active_kid.return_value = "kid"
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 200 and r.json()["access_token"] == "acc"


def test_token_refresh_token_delete_failure(test_client, mock_oauth, mock_jwks):
    entry = MagicMock(
        ura_number="1",
        scopes="s",
        audience="a",
        mtls_x5t_s256="fp",
        extra_claims={"source_id": "source", "authorized_role": "role"},
    )
    mock_oauth.validate_refresh_token.return_value = entry
    mock_oauth.generate_tokens.return_value = ("acc", "ref")
    mock_oauth.delete_refresh_token.side_effect = Exception("fail")
    mock_jwks.get_active_kid.return_value = "kid"
    r = test_client.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"})
    assert r.status_code == 200


@pytest.mark.parametrize(
    "cert,pem,scope,valid_scope,find_oin,msg",
    [
        ((False, None), [], None, True, None, "Failed to extract OIN certificate"),
        ((True, _OIN), [], None, True, None, "Failed to extract OIN certificate"),
        ((True, _OIN), ["p"], None, True, None, "Scope is required"),
        ((True, _OIN), ["p"], "s", False, None, "Scope not recognized"),
        ((True, None), ["p"], "s", True, None, "oin_number is required"),
        ((True, _OIN), ["p"], "s", True, None, "OIN number or Source-ID not recognized"),
    ],
)
@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_oin_errors(
    mock_fp, test_client, mock_ca, mock_oin, mock_jwt, oin_enabled_config, cert, pem, scope, valid_scope, find_oin, msg
):
    mock_fp.return_value = "fp"
    mock_ca.is_oin_certificate.return_value = cert
    mock_ca.get_pem_from_request.return_value = pem
    mock_jwt.validate_scope.return_value = valid_scope
    mock_oin.find_oin.return_value = find_oin
    r = test_client.post(
        "/oauth/token", data={"grant_type": "client_credentials", **({"scope": scope} if scope else {})}
    )
    assert r.status_code == 401 and msg in r.json()["error_description"]


@patch(FINGERPRINT_PATCH)
def test_token_client_credentials_oin_success(
    mock_fp, test_client, mock_ca, mock_oin, mock_jwt, mock_oauth, mock_jwks, oin_enabled_config
):
    mock_fp.return_value = mock_jwks.get_active_kid.return_value = "kid"
    mock_ca.is_oin_certificate.return_value = (True, _OIN)
    mock_ca.get_pem_from_request.return_value = ["p"]
    mock_jwt.validate_scope.return_value = True
    mock_oin.find_oin.return_value = UraNumber("12345678")
    mock_oauth.generate_tokens.return_value = ("acc", "ref")
    r = test_client.post("/oauth/token", data={"grant_type": "client_credentials", "scope": "scope"})
    assert r.status_code == 200 and r.json()["access_token"] == "acc"
    _, kwargs = mock_oauth.generate_tokens.call_args
    claims = kwargs.get("extra_claims", {})
    assert isinstance(claims, ExtraClaims)
    assert claims.oin_number == _OIN
