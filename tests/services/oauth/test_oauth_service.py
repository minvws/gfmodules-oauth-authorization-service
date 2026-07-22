from unittest.mock import MagicMock

import pytest

from app.models.auth.context import AuthContext
from app.models.oin import Oin
from app.models.registration_result import RegistrationResult
from app.models.token_request import TokenRequest
from app.oauth_exceptions import (
    OAuthInvalidClientError,
    OAuthInvalidRequestError,
    OAuthServerError,
)
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    ManagementApiError,
    RegistrationNotFoundError,
)
from app.services.oauth.oauth_service import OAuthService

TARGET_AUDIENCE = "https://api.example.com"
CLIENT_OIN = Oin("00000001000000010000")


@pytest.fixture()
def auth_context() -> AuthContext:
    return AuthContext(client_organization_id=CLIENT_OIN, client_common_name="test-client")


@pytest.fixture()
def token_request() -> TokenRequest:
    return TokenRequest.model_construct(
        grant_type="client_credentials",
        target_audience=TARGET_AUDIENCE,
        scope="prs:read",
        organization_id="90000106",
    )


@pytest.fixture()
def oauth_service() -> OAuthService:
    return OAuthService(
        config=MagicMock(),
        jwks_service=MagicMock(),
        management_api_service=MagicMock(),
        allowed_audiences={TARGET_AUDIENCE},
    )


def test_registration_not_found_maps_to_invalid_client(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.side_effect = RegistrationNotFoundError("not found")  # type: ignore

    with pytest.raises(OAuthInvalidClientError):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_invalid_organization_id_maps_to_invalid_request(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.side_effect = InvalidRequestFieldsError("bad id")  # type: ignore

    with pytest.raises(OAuthInvalidRequestError):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_generic_management_api_error_maps_to_server_error(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.side_effect = ManagementApiError("boom")  # type: ignore

    with pytest.raises(OAuthServerError):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_resolve_unregistered_scope_raises_invalid_client(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.return_value = RegistrationResult(  # type: ignore
        allowed_scopes=["prs:write"],
        organization_name="Test Org",
    )

    with pytest.raises(OAuthInvalidClientError):
        oauth_service.validate_and_get_token(auth_context, token_request)
