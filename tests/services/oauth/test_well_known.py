from unittest.mock import MagicMock

from app.config import ConfigOAuth
from app.services.oauth.oauth_service import OAuthService


def test_get_well_known_metadata_returns_current_contract(oauth_service: OAuthService) -> None:
    base_url = oauth_service.config.base_url

    assert oauth_service.get_well_known_metadata() == {
        "issuer": base_url,
        "token_endpoint": f"{base_url}/token",
        "jwks_uri": f"{base_url}/jwks.json",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["tls_client_auth"],
        "token_endpoint_auth_signing_alg_values_supported": ["PS256"],
    }


def test_get_well_known_metadata_accepts_empty_base_url(
    jwks_service: MagicMock,
    management_api_service: MagicMock,
) -> None:
    service = OAuthService(
        config=ConfigOAuth(base_url=""),
        jwks_service=jwks_service,
        management_api_service=management_api_service,
        allowed_audiences=set(),
    )

    assert service.get_well_known_metadata() == {
        "issuer": "",
        "token_endpoint": "/token",
        "jwks_uri": "/jwks.json",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["tls_client_auth"],
        "token_endpoint_auth_signing_alg_values_supported": ["PS256"],
    }


def test_get_well_known_metadata_does_not_advertise_unimplemented_features(oauth_service: OAuthService) -> None:
    metadata = oauth_service.get_well_known_metadata()

    # Tokens carry no cnf claim and private_key_jwt is not implemented
    assert "tls_client_certificate_bound_access_tokens" not in metadata
    assert "private_key_jwt" not in metadata["token_endpoint_auth_methods_supported"]
