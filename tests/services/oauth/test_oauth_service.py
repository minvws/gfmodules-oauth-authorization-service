from unittest.mock import MagicMock
from uuid import UUID

import jwt
import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa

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
CLIENT_ID = UUID("11111111-1111-1111-1111-111111111111")


@pytest.fixture()
def auth_context() -> AuthContext:
    return AuthContext(certificate_organization_identifier=CLIENT_OIN, client_domains=["test-client"])


@pytest.fixture()
def token_request() -> TokenRequest:
    return TokenRequest.model_construct(
        grant_type="client_credentials",
        target_audience=TARGET_AUDIENCE,
        scope="prs:read",
        organization_external_id="90000106",
        client_id=CLIENT_ID,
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
        matched_domain="test-client",
    )

    with pytest.raises(OAuthInvalidClientError):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_client_id_propagates_to_resolve_and_issued_token(
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    config = MagicMock()
    config.base_url = "https://auth.example.com"
    config.access_token_lifetime_seconds = 3600
    jwks_service = MagicMock()
    jwks_service.get_active_kid.return_value = "kid-1"
    jwks_service.get_private_key.return_value = private_key
    management_api_service = MagicMock()
    management_api_service.resolve.return_value = RegistrationResult(
        allowed_scopes=["prs:read"],
        organization_name="Test Org",
        matched_domain="test-client",
    )
    service = OAuthService(
        config=config,
        jwks_service=jwks_service,
        management_api_service=management_api_service,
        allowed_audiences={TARGET_AUDIENCE},
    )

    result = service.validate_and_get_token(auth_context, token_request)

    management_api_service.resolve.assert_called_once_with(
        organization_external_id=token_request.organization_external_id,
        client_id=CLIENT_ID,
        certificate_organization_identifier=auth_context.certificate_organization_identifier,
        client_domains=auth_context.client_domains,
        token_request_context={},
    )
    decoded = jwt.decode(result.access_token, options={"verify_signature": False})
    assert decoded["client_id"] == str(CLIENT_ID)


def test_token_request_context_cannot_override_registered_claims(auth_context: AuthContext) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    config = MagicMock()
    config.base_url = "https://auth.example.com"
    config.access_token_lifetime_seconds = 3600
    jwks_service = MagicMock()
    jwks_service.get_active_kid.return_value = "kid-1"
    jwks_service.get_private_key.return_value = private_key
    management_api_service = MagicMock()
    management_api_service.resolve.return_value = RegistrationResult(
        allowed_scopes=["prs:read"],
        organization_name="Test Org",
        matched_domain="test-client",
    )
    service = OAuthService(
        config=config,
        jwks_service=jwks_service,
        management_api_service=management_api_service,
        allowed_audiences={TARGET_AUDIENCE},
    )
    # model_construct bypasses validation, simulating context that slipped past the request model
    token_request = TokenRequest.model_construct(
        grant_type="client_credentials",
        target_audience=TARGET_AUDIENCE,
        scope="prs:read",
        organization_external_id="90000106",
        client_id=CLIENT_ID,
        iss="https://evil.example.com",
        aud="other-audience",
        sub="someone-else",
        act="spoofed",
        exp="4102444800",
        organization_name="Spoofed Org",
        org_oin="00000003000000030000",
    )
    assert token_request.model_extra is not None and "sub" in token_request.model_extra

    result = service.validate_and_get_token(auth_context, token_request)

    decoded = jwt.decode(result.access_token, options={"verify_signature": False})
    assert decoded["iss"] == "https://auth.example.com"
    assert decoded["aud"] == TARGET_AUDIENCE
    assert decoded["sub"] == "90000106"
    assert decoded["act"] == {"sub": str(CLIENT_OIN), "cn": "test-client"}
    assert isinstance(decoded["exp"], int)
    assert decoded["organization_name"] == "Test Org"
    assert decoded["org_oin"] == "00000003000000030000"
