from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request

from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthError
from oauth_client.auth_context import AuthContext, get_auth_ctx


@pytest.fixture
def mock_request():
    request = MagicMock(spec=Request)
    request.state = MagicMock()
    return request


@pytest.fixture
def mock_client_oauth_service():
    return MagicMock()


@pytest.fixture
def valid_claims():
    return {
        "sub": "12345678",
        "scope": ["read", "write"],
        "iss": "https://example.com",
        "aud": "my-service",
    }


@pytest.fixture
def valid_creds():
    return HTTPAuthorizationCredentials(scheme="bearer", credentials="sometoken")


class TestGetAuthCtx:
    def test_success(self, mock_request, mock_client_oauth_service, valid_claims, valid_creds):
        mock_client_oauth_service.verify.return_value = valid_claims

        ctx = get_auth_ctx(mock_request, valid_creds, mock_client_oauth_service)

        assert isinstance(ctx, AuthContext)
        assert ctx.claims == valid_claims
        assert ctx.scope == ["read", "write"]
        assert ctx.ura_number == UraNumber("12345678")
        assert mock_request.state.auth == ctx

    def test_missing_credentials(self, mock_request, mock_client_oauth_service):
        with pytest.raises(HTTPException) as exc:
            get_auth_ctx(mock_request, None, mock_client_oauth_service)

        assert exc.value.status_code == 401
        assert exc.value.detail == "Missing bearer token"
        mock_client_oauth_service.verify.assert_not_called()

    def test_wrong_scheme(self, mock_request, mock_client_oauth_service):
        creds = HTTPAuthorizationCredentials(scheme="basic", credentials="sometoken")

        with pytest.raises(HTTPException) as exc:
            get_auth_ctx(mock_request, creds, mock_client_oauth_service)

        assert exc.value.status_code == 401
        mock_client_oauth_service.verify.assert_not_called()

    def test_oauth_verification_failure(self, mock_request, mock_client_oauth_service, valid_creds):
        mock_client_oauth_service.verify.side_effect = OAuthError(
            status_code=401, code="invalid_token", description="Invalid token"
        )

        with pytest.raises(HTTPException) as exc:
            get_auth_ctx(mock_request, valid_creds, mock_client_oauth_service)

        assert exc.value.status_code == 401
        assert exc.value.detail == "Invalid token"

    def test_oauth_forbidden(self, mock_request, mock_client_oauth_service, valid_creds):
        mock_client_oauth_service.verify.side_effect = OAuthError(
            status_code=403, code="invalid_scope", description="Insufficient scope"
        )

        with pytest.raises(HTTPException) as exc:
            get_auth_ctx(mock_request, valid_creds, mock_client_oauth_service)

        assert exc.value.status_code == 403
        assert exc.value.detail == "Insufficient scope"

    def test_bearer_scheme_case_insensitive(self, mock_request, mock_client_oauth_service, valid_claims):
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="sometoken")
        mock_client_oauth_service.verify.return_value = valid_claims

        ctx = get_auth_ctx(mock_request, creds, mock_client_oauth_service)

        assert isinstance(ctx, AuthContext)

    def test_auth_context_stored_on_request(self, mock_request, mock_client_oauth_service, valid_claims, valid_creds):
        mock_client_oauth_service.verify.return_value = valid_claims

        ctx = get_auth_ctx(mock_request, valid_creds, mock_client_oauth_service)

        assert mock_request.state.auth is ctx
