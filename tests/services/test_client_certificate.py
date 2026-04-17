from unittest.mock import Mock, patch

import pytest

from app.models.oin import Oin
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import ClientCertificateService


@pytest.fixture
def oauth_config() -> Mock:
    config = Mock()
    config.oin_enabled = True
    config.ldn_uzi_enabled = True
    return config


@pytest.fixture
def ca_service() -> Mock:
    return Mock()


def test_resolve_returns_oin_info(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()
    oin = Oin("00000001000000000001")
    cert_pem = "pem-cert"

    ca_service.is_oin_certificate.return_value = (True, oin)
    ca_service.get_pem_from_request.return_value = [cert_pem]

    with patch("app.services.client_certificate.generate_fingerprint", return_value="fp") as fp_mock:
        result = service.resolve(request)

    assert result.cert_type == "oin"
    assert result.oin == oin
    assert result.cert_pem == cert_pem
    assert result.fingerprint == "fp"
    fp_mock.assert_called_once_with(cert_pem.encode("ascii"))


def test_resolve_returns_uzi_info(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()
    cert_pem = "pem-cert"

    ca_service.is_oin_certificate.return_value = (False, None)
    ca_service.is_uzi_server_certificate.return_value = True
    ca_service.get_pem_from_request.return_value = [cert_pem]

    with patch("app.services.client_certificate.generate_fingerprint", return_value="fp"):
        result = service.resolve(request)

    assert result.cert_type == "uzi"
    assert result.oin is None
    assert result.cert_pem == cert_pem
    assert result.fingerprint == "fp"


def test_resolve_returns_ldn_info(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()
    cert_pem = "pem-cert"

    ca_service.is_oin_certificate.return_value = (False, None)
    ca_service.is_uzi_server_certificate.return_value = False
    ca_service.is_ldn_server_certificate.return_value = True
    ca_service.get_pem_from_request.return_value = [cert_pem]

    with patch("app.services.client_certificate.generate_fingerprint", return_value="fp"):
        result = service.resolve(request)

    assert result.cert_type == "ldn"
    assert result.oin is None
    assert result.cert_pem == cert_pem
    assert result.fingerprint == "fp"


def test_resolve_raises_on_unknown_ca(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()

    ca_service.is_oin_certificate.return_value = (False, None)
    ca_service.is_uzi_server_certificate.return_value = False
    ca_service.is_ldn_server_certificate.return_value = False

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        service.resolve(request)

    assert "Unknown client certificate authority." in str(exc_info.value)


def test_resolve_raises_when_cert_missing(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()

    ca_service.is_oin_certificate.return_value = (False, None)
    ca_service.is_uzi_server_certificate.return_value = True
    ca_service.get_pem_from_request.return_value = []

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        service.resolve(request)

    assert "Failed to extract client certificate from request." in str(exc_info.value)
