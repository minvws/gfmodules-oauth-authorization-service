import json
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from jwcrypto import jwk, jws, jwt
from pytest_mock import MockerFixture

from app.models.auth.context import AuthContext
from app.models.registration_result import RegistrationResult
from app.models.token_request import TokenRequest
from app.services.oauth.oauth_service import OAuthService

FIXED_NOW = 1_700_000_000
FIXED_JTI = UUID("8c2a50da-9c9a-44d8-a8fa-95475bc02b6c")


def _decode_and_verify(
    access_token: str,
    public_key: jwk.JWK,
) -> tuple[dict[str, Any], dict[str, Any]]:
    verified = jwt.JWT(
        jwt=access_token,
        key=public_key,
        algs=["PS256"],
        expected_type="JWS",
        check_claims=False,
        strict_serialization=True,
    )
    return json.loads(verified.header), json.loads(verified.claims)


def test_validate_and_get_token_returns_expected_signed_token(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    private_key: jwk.JWK,
    jwks_service: MagicMock,
    management_api_service: MagicMock,
    active_kid: str,
    registration_result: RegistrationResult,
    mocker: MockerFixture,
) -> None:
    mocker.patch("app.services.oauth.oauth_service.time.time", return_value=FIXED_NOW)
    mocker.patch("app.services.oauth.oauth_service.uuid.uuid4", return_value=FIXED_JTI)

    response = oauth_service.validate_and_get_token(auth_context, token_request)

    header, claims = _decode_and_verify(response.access_token, jwk.JWK(**private_key.export_public(as_dict=True)))
    token_request_context = token_request.model_extra or {}
    assert header == {"alg": "PS256", "kid": active_kid, "typ": "JWT"}
    assert claims == {
        "act": {
            "cn": registration_result.matched_domain,
            "sub": str(auth_context.certificate_organization_identifier),
        },
        "aud": token_request.target_audience,
        "client_id": str(token_request.client_id),
        "exp": FIXED_NOW + oauth_service.config.access_token_lifetime_seconds,
        "iat": FIXED_NOW,
        "iss": oauth_service.config.base_url,
        "jti": str(FIXED_JTI),
        "nbf": FIXED_NOW,
        "organization_name": registration_result.organization_name,
        "scope": token_request.scope,
        "source_id": token_request_context["source_id"],
        "sub": token_request.organization_external_id,
    }
    assert response.scope == token_request.scope
    jwks_service.get_active_kid.assert_called_once_with()
    jwks_service.get_signing_key.assert_called_once_with(active_kid)
    management_api_service.resolve.assert_called_once_with(
        organization_external_id=token_request.organization_external_id,
        client_id=token_request.client_id,
        certificate_organization_identifier=auth_context.certificate_organization_identifier,
        client_domains=auth_context.client_domains,
        token_request_context=token_request_context,
    )


def test_access_token_rejects_wrong_key(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
) -> None:
    response = oauth_service.validate_and_get_token(auth_context, token_request)
    wrong_key = jwk.JWK.generate(kty="RSA", size=2048)

    with pytest.raises(jws.InvalidJWSSignature):
        _decode_and_verify(response.access_token, wrong_key)


def test_access_tokens_have_unique_uuid_jti_values(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    private_key: jwk.JWK,
) -> None:
    first = oauth_service.validate_and_get_token(auth_context, token_request)
    second = oauth_service.validate_and_get_token(auth_context, token_request)

    public_key = jwk.JWK(**private_key.export_public(as_dict=True))
    _, first_claims = _decode_and_verify(first.access_token, public_key)
    _, second_claims = _decode_and_verify(second.access_token, public_key)
    first_jti = UUID(first_claims["jti"])
    second_jti = UUID(second_claims["jti"])
    assert first_jti != second_jti


def test_private_key_lookup_error_propagates(
    oauth_service: OAuthService,
    auth_context: AuthContext,
    token_request: TokenRequest,
    jwks_service: MagicMock,
    active_kid: str,
) -> None:
    jwks_service.get_signing_key.side_effect = FileNotFoundError(active_kid)

    with pytest.raises(FileNotFoundError, match=active_kid):
        oauth_service.validate_and_get_token(auth_context, token_request)
