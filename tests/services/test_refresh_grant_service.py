from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.oauth_exceptions import OAuthInvalidClientError
from app.services.oauth_grants.refresh_grant_service import RefreshTokenGrantService


@pytest.fixture
def refresh_entry() -> SimpleNamespace:
    return SimpleNamespace(
        ura_number="12345678",
        audience="https://api.example.com",
        scopes="epd:read",
        mtls_x5t_s256="stored-fingerprint",
        extra_claims={},
        expires_at=datetime.now(timezone.utc),
    )


@pytest.fixture
def service() -> tuple[RefreshTokenGrantService, Mock, Mock, Mock]:
    oauth_service = Mock()
    client_certificate_service = Mock()
    management_api_service = Mock()
    grant_service = RefreshTokenGrantService(
        oauth_service=oauth_service,
        client_certificate_service=client_certificate_service,
        management_api_service=management_api_service,
    )
    return grant_service, oauth_service, client_certificate_service, management_api_service


def test_process_raises_on_fingerprint_mismatch(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, cert_service, _management_api_service = service
    oauth_service.validate_refresh_token.return_value = refresh_entry
    cert_service.resolve.return_value = SimpleNamespace(cert_type="uzi", fingerprint="other-fingerprint")

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        grant_service.process(Mock(), "raw-refresh-token")

    assert "mTLS certificate fingerprint mismatch." in str(exc_info.value)
    oauth_service.rotate_tokens.assert_not_called()


def test_process_raises_when_stored_fingerprint_missing(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, cert_service, _management_api_service = service
    refresh_entry.mtls_x5t_s256 = ""
    oauth_service.validate_refresh_token.return_value = refresh_entry
    cert_service.resolve.return_value = SimpleNamespace(cert_type="uzi", fingerprint="any-fingerprint")

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        grant_service.process(Mock(), "raw-refresh-token")

    assert "mTLS certificate fingerprint mismatch." in str(exc_info.value)
    oauth_service.rotate_tokens.assert_not_called()


def test_process_uses_stored_fingerprint_on_success(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, cert_service, _management_api_service = service
    oauth_service.validate_refresh_token.return_value = refresh_entry
    oauth_service.rotate_tokens.return_value = ("access", "refresh")
    cert_service.resolve.return_value = SimpleNamespace(cert_type="uzi", fingerprint="stored-fingerprint")

    result = grant_service.process(Mock(), "raw-refresh-token")

    assert result.access_token == "access"
    assert result.refresh_token == "refresh"
    assert result.scope == "epd:read"
    assert result.ura_number == "12345678"

    oauth_service.rotate_tokens.assert_called_once_with(refresh_entry)


def test_process_validates_oin_when_oin_cert(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, cert_service, management_api_service = service
    oauth_service.validate_refresh_token.return_value = refresh_entry
    oauth_service.rotate_tokens.return_value = ("access", "refresh")
    cert_service.resolve.return_value = SimpleNamespace(cert_type="oin", fingerprint="stored-fingerprint")

    grant_service.process(Mock(), "raw-refresh-token")

    management_api_service.validate_refresh_oin.assert_called_once_with(
        cert_service.resolve.return_value, refresh_entry
    )
