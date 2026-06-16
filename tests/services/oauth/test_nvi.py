from unittest.mock import MagicMock, patch

import pytest

from app.config import ConfigOAuth
from app.models.oin import Oin
from app.models.token_grants import NviExtraClaims
from app.models.ura import UraNumber
from app.services.jwks import JwksService
from app.services.oauth.nvi import NVIOAuthService


@pytest.fixture
def nvi_oauth_config() -> MagicMock:
    config = MagicMock(spec=ConfigOAuth)
    config.base_url = "https://oauth.example.com"
    config.access_token_lifetime_seconds = 3600
    return config


@pytest.fixture
def mock_jwks_service() -> MagicMock:
    return MagicMock(spec=JwksService)


@pytest.fixture
def ura_number() -> UraNumber:
    return UraNumber("12345678")


@pytest.fixture
def oin() -> Oin:
    return Oin("12345678901234567890")


@pytest.fixture
def nvi_extra_claims(oin: Oin) -> NviExtraClaims:
    return NviExtraClaims(oin=oin, source_id="source123", authorized_role="admin", mandate_id="mandate456")


@pytest.fixture
def nvi_auth_service(nvi_oauth_config: MagicMock, mock_jwks_service: MagicMock) -> NVIOAuthService:
    return NVIOAuthService(nvi_oauth_config, mock_jwks_service)


def test_generate_token_should_succeed(
    nvi_auth_service: NVIOAuthService,
    mock_jwks_service: MagicMock,
    ura_number: UraNumber,
) -> None:
    fingerprint = "fp"

    kid = "kid"
    private_key = "private_key"
    mock_jwks_service.get_active_kid.return_value = kid
    mock_jwks_service.get_private_key.return_value = private_key

    expected = "some-token"

    with patch("app.services.oauth.nvi.jwt.encode", return_value=expected):
        actual = nvi_auth_service.generate_token(
            target_aud="some-audience",
            scopes="epd:read",
            fingerprint=fingerprint,
            ura_number=ura_number,
        )

    assert actual == expected
