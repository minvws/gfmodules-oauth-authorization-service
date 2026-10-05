import json
from unittest.mock import MagicMock

import pytest
from jwcrypto import jwk, jwt

from app.models.auth.context import AuthContext
from app.models.registration_result import RegistrationResult
from app.models.token_request import TokenRequest
from app.oauth_exceptions import (
    OAuthError,
    OAuthInvalidClientError,
    OAuthInvalidGrantType,
    OAuthInvalidRequestError,
    OAuthServerError,
)
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    ManagementApiError,
    RegistrationNotFoundError,
)
from app.services.oauth.oauth_service import OAuthService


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


def test_generic_management_api_error_maps_to_server_error(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    management_api_service: MagicMock,
) -> None:
    management_api_service.resolve.side_effect = ManagementApiError("boom")

    with pytest.raises(OAuthServerError, match="Unable to process current request"):
        oauth_service.validate_and_get_token(auth_context, token_request)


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


@pytest.mark.parametrize(
    ("error", "code", "status_code"),
    [
        pytest.param(OAuthError("custom_error", "message"), "custom_error", 400, id="base"),
        pytest.param(OAuthInvalidClientError("message"), "invalid_client", 400, id="invalid-client"),
        pytest.param(OAuthInvalidGrantType("message"), "invalid_grant", 400, id="invalid-grant"),
        pytest.param(OAuthInvalidRequestError("message"), "invalid_request", 400, id="invalid-request"),
        pytest.param(OAuthServerError("message"), "server_error", 500, id="server-error"),
    ],
)
def test_oauth_error_contract(error: OAuthError, code: str, status_code: int) -> None:
    assert error.code == code
    assert error.description == "message"
    assert error.status_code == status_code
    assert str(error) == "message"
