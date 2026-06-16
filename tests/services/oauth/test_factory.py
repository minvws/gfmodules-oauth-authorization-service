from unittest.mock import Mock

from app.config import ConfigOAuth
from app.services.jwks import JwksService
from app.services.oauth.factory import OAuthServiceFactory
from app.services.oauth.nvi import NVIOAuthService
from app.services.oauth.prs import PrsOAuthService


def test_create_prs_oauth_service() -> None:
    # Setup config and jwks service
    config = ConfigOAuth(
        base_url="https://api.example.com",
        access_token_lifetime_seconds=3600,
        expected_audience="test-audience",
        x5c_ca_certs="/path/to/cert.pem",
        oin_ca_cert="/path/to/oin-cert.pem",
        allowed_scopes=["scope1", "scope2"],
        allowed_audiences=["aud1", "aud2"],
    )

    jwks_service = Mock(spec=JwksService)

    # Create service
    service = OAuthServiceFactory.create("prs", config, jwks_service)

    # Verify it's a PrsOAuthService instance
    assert isinstance(service, PrsOAuthService)


def test_create_nvi_oauth_service() -> None:
    # Setup config and jwks service
    config = ConfigOAuth(
        base_url="https://api.example.com",
        access_token_lifetime_seconds=3600,
        expected_audience="test-audience",
        x5c_ca_certs="/path/to/cert.pem",
        oin_ca_cert="/path/to/oin-cert.pem",
        allowed_scopes=["scope1", "scope2"],
        allowed_audiences=["aud1", "aud2"],
    )

    jwks_service = Mock(spec=JwksService)
    # Create service
    service = OAuthServiceFactory.create("nvi", config, jwks_service)

    # Verify it's a NVIOAuthService instance
    assert isinstance(service, NVIOAuthService)
