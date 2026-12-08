import json
from unittest.mock import MagicMock

import pytest
from gfmodules.logging import LoggingStreams, bind_context
from gfmodules.logging.testing import capture_stream
from jwcrypto import jwk, jwt

from app.logging.events import CERTIFICATE_ORGANIZATION_IDENTIFIER, CLIENT_ID, REPRESENTED_ORGANIZATION_IDENTIFIER
from app.models.auth.context import AuthContext
from app.models.external_id import IdentifierType
from app.models.registration_result import RegistrationResult
from app.models.token_request import TokenRequest
from app.oauth_exceptions import (
    OAuthError,
    OAuthInvalidClientError,
    OAuthInvalidGrantType,
    OAuthInvalidRequestError,
)
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    ManagementApiError,
    ManagementApiUnavailableError,
    RegistrationNotFoundError,
)
from app.services.oauth import oauth_service as oauth_service_module
from app.services.oauth.oauth_service import OAuthService
from tests.services.oauth.conftest import CLIENT_OIN


def test_unsupported_grant_type_raises_invalid_grant(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    unsupported_request = token_request.model_copy(update={"grant_type": "password"})

    with pytest.raises(OAuthInvalidGrantType, match="unsupported grant type"):
        oauth_service.validate_and_get_token(auth_context, unsupported_request)
    management_api_service.resolve.assert_not_called()


def test_disallowed_audience_raises_invalid_client(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    disallowed_request = token_request.model_copy(update={"target_audience": "https://other.example.com"})

    with pytest.raises(OAuthInvalidClientError, match="target audience not allowed for this client"):
        oauth_service.validate_and_get_token(auth_context, disallowed_request)
    management_api_service.resolve.assert_not_called()


def test_registration_not_found_maps_to_invalid_client(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    management_api_service.resolve.side_effect = RegistrationNotFoundError("not found")

    with pytest.raises(OAuthInvalidClientError, match="not found"):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_invalid_organization_id_maps_to_invalid_request(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    management_api_service.resolve.side_effect = InvalidRequestFieldsError("bad id")

    with pytest.raises(OAuthInvalidRequestError, match="bad id"):
        oauth_service.validate_and_get_token(auth_context, token_request)


@pytest.mark.parametrize("failure", [ManagementApiError("boom"), ManagementApiUnavailableError("unreachable")])
def test_a_management_api_failure_reaches_the_router_unchanged(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
    failure: ManagementApiError,
) -> None:
    management_api_service.resolve.side_effect = failure

    with pytest.raises(type(failure)) as raised:
        oauth_service.validate_and_get_token(auth_context, token_request)
    assert raised.value is failure


def test_resolve_unregistered_scope_raises_invalid_client(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
    registration_result: RegistrationResult,
) -> None:
    management_api_service.resolve.return_value = registration_result.model_copy(
        update={"allowed_scopes": ["prs:write"]}
    )

    with pytest.raises(OAuthInvalidClientError, match="Requested scopes are not registered"):
        oauth_service.validate_and_get_token(auth_context, token_request)


def test_client_id_propagates_to_resolve_and_issued_token(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    private_key: jwk.JWK,
    management_api_service: MagicMock,
) -> None:
    request_without_context = TokenRequest.model_construct(
        grant_type=token_request.grant_type,
        target_audience=token_request.target_audience,
        scope=token_request.scope,
        organization_external_id=token_request.organization_external_id,
        client_id=token_request.client_id,
    )

    result = oauth_service.validate_and_get_token(auth_context, request_without_context)

    management_api_service.resolve.assert_called_once_with(
        organization_external_id=token_request.organization_external_id,
        client_id=token_request.client_id,
        certificate_organization_identifier=auth_context.certificate_organization_identifier,
        client_domains=auth_context.client_domains,
        token_request_context={},
    )
    verified = jwt.JWT(
        jwt=result.access_token,
        key=jwk.JWK(**private_key.export_public(as_dict=True)),
        algs=["PS256"],
        expected_type="JWS",
    )
    decoded = json.loads(verified.claims)
    assert decoded["client_id"] == str(token_request.client_id)


def test_token_request_context_cannot_override_registered_claims(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    private_key: jwk.JWK,
    registration_result: RegistrationResult,
) -> None:
    # model_construct bypasses validation, simulating context that slipped past the request model
    injected_request = TokenRequest.model_construct(
        grant_type=token_request.grant_type,
        target_audience=token_request.target_audience,
        scope=token_request.scope,
        organization_external_id=token_request.organization_external_id,
        client_id=token_request.client_id,
        iss="https://evil.example.com",
        aud="other-audience",
        sub="someone-else",
        act="spoofed",
        exp="4102444800",
        organization_name="Spoofed Org",
        org_oin="00000003000000030000",
    )
    assert injected_request.model_extra is not None
    assert "sub" in injected_request.model_extra

    result = oauth_service.validate_and_get_token(auth_context, injected_request)

    verified = jwt.JWT(
        jwt=result.access_token,
        key=jwk.JWK(**private_key.export_public(as_dict=True)),
        algs=["PS256"],
        expected_type="JWS",
    )
    decoded = json.loads(verified.claims)
    assert decoded["iss"] == oauth_service.config.base_url
    assert decoded["aud"] == token_request.target_audience
    assert decoded["sub"] == token_request.organization_external_id
    assert decoded["act"] == {
        "sub": str(auth_context.certificate_organization_identifier),
        "cn": registration_result.matched_domain,
    }
    assert isinstance(decoded["exp"], int)
    assert decoded["organization_name"] == registration_result.organization_name
    assert decoded["org_oin"] == "00000003000000030000"


@pytest.mark.parametrize(
    ("error", "code", "status_code"),
    [
        pytest.param(OAuthError("custom_error", "message"), "custom_error", 400, id="base"),
        pytest.param(OAuthInvalidClientError("message"), "invalid_client", 400, id="invalid-client"),
        pytest.param(OAuthInvalidGrantType("message"), "invalid_grant", 400, id="invalid-grant"),
        pytest.param(OAuthInvalidRequestError("message"), "invalid_request", 400, id="invalid-request"),
    ],
)
def test_oauth_error_contract(error: OAuthError, code: str, status_code: int) -> None:
    assert error.code == code
    assert error.description == "message"
    assert error.status_code == status_code
    assert str(error) == "message"


def test_successful_issuance_emits_token_issued_to_siem(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    registration_result: RegistrationResult,
) -> None:
    certificate_identifier = str(auth_context.certificate_organization_identifier)
    requester = {
        CERTIFICATE_ORGANIZATION_IDENTIFIER.name: certificate_identifier,
        CLIENT_ID.name: str(token_request.client_id),
        REPRESENTED_ORGANIZATION_IDENTIFIER.name: token_request.organization_external_id,
    }
    with (
        capture_stream(LoggingStreams.SIEM, oauth_service_module.logger.name) as siem_stream,
        bind_context(requester),
    ):
        oauth_service.validate_and_get_token(auth_context, token_request)

    assert len(siem_stream) == 1
    event = siem_stream[0]
    assert event[CERTIFICATE_ORGANIZATION_IDENTIFIER.name] == certificate_identifier
    # The domain the registration matched, not the list the certificate presented
    assert event["client_domain"] == registration_result.matched_domain
    assert event["client_domain"] != auth_context.client_domains[0]
    assert event["client_id"] == str(token_request.client_id)
    assert event["represented_organization_identifier"] == token_request.organization_external_id
    assert event["target_audience"] == token_request.target_audience
    assert event["requested_scope"] == token_request.scope
    assert event["token_lifetime_seconds"] == oauth_service.config.access_token_lifetime_seconds


def test_failed_issuance_does_not_emit_token_issued(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    management_api_service.resolve.side_effect = RegistrationNotFoundError("not found")

    with (
        capture_stream(LoggingStreams.SIEM, oauth_service_module.logger.name) as siem_stream,
        pytest.raises(OAuthInvalidClientError),
    ):
        oauth_service.validate_and_get_token(auth_context, token_request)

    assert all("token_lifetime_seconds" not in event for event in siem_stream)


@pytest.mark.parametrize(
    "default_type, presented, expected",
    [
        (IdentifierType.URA, "90000106", "ura:90000106"),
        (IdentifierType.URA, "123", "ura:00000123"),
        (IdentifierType.OIN, "00000001000000020000", "oin:00000001000000020000"),
        (IdentifierType.URA, "kvk:12345678", "kvk:12345678"),
        (IdentifierType.OIN, "ura:90000106", "ura:90000106"),
    ],
)
def test_organization_external_id_is_typed_in_resolve_and_token(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
    private_key: jwk.JWK,
    default_type: IdentifierType,
    presented: str,
    expected: str,
) -> None:
    oauth_service.config.default_external_id_type = default_type
    token_request.organization_external_id = presented

    response = oauth_service.validate_and_get_token(auth_context, token_request)

    assert management_api_service.resolve.call_args.kwargs["organization_external_id"] == expected
    verified = jwt.JWT(
        jwt=response.access_token,
        key=jwk.JWK(**private_key.export_public(as_dict=True)),
        algs=["PS256"],
        expected_type="JWS",
    )
    claims = json.loads(verified.claims)
    assert claims["sub"] == expected
    assert claims["act"]["sub"] == str(CLIENT_OIN)
    assert claims["act"]["sub"].startswith("oin:")


@pytest.mark.parametrize("presented", ["", "abc:90000106", "ura:123456789", "90000106"])
def test_invalid_organization_external_id_raises_invalid_request(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
    presented: str,
) -> None:
    token_request.organization_external_id = presented

    with pytest.raises(OAuthInvalidRequestError, match="invalid organization_external_id"):
        oauth_service.validate_and_get_token(auth_context, token_request)
    management_api_service.resolve.assert_not_called()
