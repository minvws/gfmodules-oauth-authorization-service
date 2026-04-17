from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import ANY, Mock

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
    jwks_service = Mock()
    client_certificate_service = Mock()
    grant_service = RefreshTokenGrantService(
        oauth_service=oauth_service,
        jwks_service=jwks_service,
        client_certificate_service=client_certificate_service,
    )
    return grant_service, oauth_service, jwks_service, client_certificate_service


def test_process_raises_on_fingerprint_mismatch(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, _jwks_service, cert_service = service
    oauth_service.validate_refresh_token.return_value = refresh_entry
    cert_service.resolve.return_value = SimpleNamespace(fingerprint="other-fingerprint")

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        grant_service.process(Mock(), "raw-refresh-token")

    assert "mTLS certificate fingerprint mismatch." in str(exc_info.value)
    oauth_service.generate_tokens.assert_not_called()
    oauth_service.delete_refresh_token.assert_not_called()


def test_process_raises_when_stored_fingerprint_missing(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, _jwks_service, cert_service = service
    refresh_entry.mtls_x5t_s256 = ""
    oauth_service.validate_refresh_token.return_value = refresh_entry
    cert_service.resolve.return_value = SimpleNamespace(fingerprint="any-fingerprint")

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        grant_service.process(Mock(), "raw-refresh-token")

    assert "mTLS certificate fingerprint mismatch." in str(exc_info.value)
    oauth_service.generate_tokens.assert_not_called()


def test_process_uses_stored_fingerprint_on_success(
    service: tuple[RefreshTokenGrantService, Mock, Mock, Mock],
    refresh_entry: SimpleNamespace,
) -> None:
    grant_service, oauth_service, jwks_service, cert_service = service
    oauth_service.validate_refresh_token.return_value = refresh_entry
    oauth_service.generate_tokens.return_value = ("access", "refresh")
    cert_service.resolve.return_value = SimpleNamespace(fingerprint="stored-fingerprint")
    jwks_service.get_active_kid.return_value = "kid-1"
    jwks_service.get_private_key.return_value = "private-key"

    result = grant_service.process(Mock(), "raw-refresh-token")

    assert result.access_token == "access"
    assert result.refresh_token == "refresh"
    assert result.scope == "epd:read"
    assert result.ura_number == "12345678"

    oauth_service.generate_tokens.assert_called_once_with(
        ANY,
        "https://api.example.com",
        "epd:read",
        "stored-fingerprint",
        "kid-1",
        "private-key",
        extra_claims=ANY,
    )
    oauth_service.delete_refresh_token.assert_called_once_with(refresh_entry)
