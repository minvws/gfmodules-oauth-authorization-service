from unittest.mock import MagicMock, patch

import pytest

from app.config import ConfigOAuth
from app.models.oin import Oin
from app.services.jwks import JwksService
from app.services.oauth.prs import PrsOAuthService


@pytest.fixture
def prs_oauth_config() -> MagicMock:
    config = MagicMock(spec=ConfigOAuth)
    config.base_url = "https://oauth.example.com"
    config.access_token_lifetime_seconds = 3600
    return config


@pytest.fixture
def mock_jwks_service() -> MagicMock:
    return MagicMock(spec=JwksService)


@pytest.fixture
def oin() -> Oin:
    return Oin("12345678901234567890")


@pytest.fixture
def prs_oauth_service(prs_oauth_config: MagicMock, mock_jwks_service: MagicMock) -> PrsOAuthService:
    return PrsOAuthService(prs_oauth_config, mock_jwks_service)


def test_generate_token_should_succeed(
    prs_oauth_service: PrsOAuthService,
    mock_jwks_service: MagicMock,
    oin: Oin,
) -> None:
    fingerprint = "fp"

    kid = "kid"
    private_key = "private_key"
    mock_jwks_service.get_active_kid.return_value = kid
    mock_jwks_service.get_private_key.return_value = private_key

    expected = "some-token"

    with patch("app.services.oauth.nvi.jwt.encode", return_value=expected):
        actual = prs_oauth_service.generate_token(
            target_aud="some-audience",
            scopes="epd:read",
            fingerprint=fingerprint,
            oin=oin,
        )

    assert actual == expected
