from unittest.mock import MagicMock
from uuid import UUID

import pytest
from jwcrypto import jwk

from app.config import ConfigOAuth
from app.models.auth.context import AuthContext
from app.models.external_id import ExternalId
from app.models.registration_result import RegistrationResult
from app.models.token_request import TokenRequest
from app.services.jwks import JwksService
from app.services.management_api.api import ManagementApiService
from app.services.oauth.oauth_service import OAuthService

BASE_URL = "https://auth.example.com"
TARGET_AUDIENCE = "https://api.example.com"
ACTIVE_KID = "key1"
TOKEN_LIFETIME_SECONDS = 3600
ORGANIZATION_EXTERNAL_ID = "ura:90000106"
ORGANIZATION_NAME = "Test Org"
CLIENT_OIN = ExternalId("oin:00000001000000010000")
CLIENT_ID = UUID("11111111-1111-1111-1111-111111111111")


@pytest.fixture
def auth_context() -> AuthContext:
    return AuthContext(
        certificate_organization_identifier=CLIENT_OIN,
        client_domains=["test-client", "test-client-san"],
    )


@pytest.fixture
def token_request() -> TokenRequest:
    return TokenRequest.model_construct(
        grant_type="client_credentials",
        target_audience=TARGET_AUDIENCE,
        scope="prs:read",
        organization_external_id=ORGANIZATION_EXTERNAL_ID,
        client_id=CLIENT_ID,
        source_id="src-42",
    )


@pytest.fixture
def active_kid() -> str:
    return ACTIVE_KID


@pytest.fixture
def registration_result() -> RegistrationResult:
    return RegistrationResult(
        allowed_scopes=["prs:read"],
        organization_name=ORGANIZATION_NAME,
        matched_domain="test-client-san",
    )


@pytest.fixture
def private_key(active_kid: str) -> jwk.JWK:
    return jwk.JWK.generate(kty="RSA", size=2048, kid=active_kid, use="sig", alg="PS256")


@pytest.fixture
def jwks_service(private_key: jwk.JWK, active_kid: str) -> MagicMock:
    service = MagicMock(spec=JwksService)
    service.get_active_kid.return_value = active_kid
    service.get_signing_key.return_value = private_key
    return service


@pytest.fixture
def management_api_service(registration_result: RegistrationResult) -> MagicMock:
    service = MagicMock(spec=ManagementApiService)
    service.resolve.return_value = registration_result
    return service


@pytest.fixture
def oauth_service(
    jwks_service: MagicMock,
    management_api_service: MagicMock,
) -> OAuthService:
    return OAuthService(
        config=ConfigOAuth(
            base_url=BASE_URL,
            access_token_lifetime_seconds=TOKEN_LIFETIME_SECONDS,
        ),
        jwks_service=jwks_service,
        management_api_service=management_api_service,
        allowed_audiences={TARGET_AUDIENCE},
    )
