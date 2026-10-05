from unittest.mock import MagicMock
from uuid import UUID

import jwt
import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa
from gfmodules.logging import LoggingStreams
from gfmodules.logging.testing import capture_stream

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
from app.services.oauth import oauth_service as oauth_service_module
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


def test_resolve_unregistered_scope_emits_invalid_request_to_siem(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.return_value = RegistrationResult(  # type: ignore
        allowed_scopes=["prs:write"],
        organization_name="Test Org",
        matched_domain="test-client",
    )

    with capture_stream(LoggingStreams.SIEM, oauth_service_module.logger.name) as siem_stream:
        with pytest.raises(OAuthInvalidClientError):
            oauth_service.validate_and_get_token(auth_context, token_request)

    assert len(siem_stream) == 1
    assert siem_stream[0]["error_reason"] == "scope not in allowed scopes"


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


def test_successful_issuance_emits_token_issued_to_siem(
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
        matched_domain="matched.example.nl",
    )
    service = OAuthService(
        config=config,
        jwks_service=jwks_service,
        management_api_service=management_api_service,
        allowed_audiences={TARGET_AUDIENCE},
    )

    with capture_stream(LoggingStreams.SIEM, oauth_service_module.logger.name) as siem_stream:
        service.validate_and_get_token(auth_context, token_request)

    assert len(siem_stream) == 1
    event = siem_stream[0]
    assert event["oin"] == str(CLIENT_OIN)
    # The domain the registration matched, not the list the certificate presented
    assert event["client_domain"] == "matched.example.nl"
    assert event["client_id"] == str(CLIENT_ID)
    assert event["organization_external_id"] == "90000106"
    assert event["target_audience"] == TARGET_AUDIENCE
    assert event["requested_scope"] == "prs:read"
    assert event["token_lifetime_seconds"] == 3600


def test_failed_issuance_does_not_emit_token_issued(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    oauth_service.management_api_service.resolve.side_effect = RegistrationNotFoundError("not found")  # type: ignore

    with capture_stream(LoggingStreams.SIEM, oauth_service_module.logger.name) as siem_stream:
        with pytest.raises(OAuthInvalidClientError):
            oauth_service.validate_and_get_token(auth_context, token_request)

    assert all("token_lifetime_seconds" not in event for event in siem_stream)
