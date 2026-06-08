from unittest.mock import Mock, patch

import pytest
from fastapi import Request

from app.models.oin import Oin
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import ClientCertificateService


@pytest.fixture
def oauth_config() -> Mock:
    config = Mock()
    return config


@pytest.fixture
def ca_service() -> Mock:
    return Mock()


def test_resolve_returns_cert_info(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()
    oin = Oin("00000001000000000001")
    cert_pem = "pem-cert"

    ca_service.get_pem_from_cert.return_value = [cert_pem]
    ca_service.get_x509_from_pem.return_value = ["some-x509"]
    ca_service.is_server_certificate.return_value = True
    ca_service.get_oin.return_value = oin

    with patch("app.services.client_certificate.generate_fingerprint", return_value="fp") as fp_mock:
        result = service.resolve(request)

    assert result.oin == oin
    assert result.cert_pem == cert_pem
    assert result.fingerprint == "fp"
    fp_mock.assert_called_once_with(cert_pem.encode("ascii"))


def test_resolve_raises_on_unknown_ca(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock()
    cert_pem = "some-unknown-pem-cert"
    ca_service.get_pem_from_cert.return_value = [cert_pem]
    ca_service.get_x509_from_pem.return_value = ["some-x509"]
    ca_service.is_server_certificate.return_value = False

    with pytest.raises(OAuthInvalidClientError) as exc_info:
        service.resolve(request)

    assert "Invalid server certificate" in str(exc_info.value)


def test_resolve_raises_on_missing_header(oauth_config: Mock, ca_service: Mock) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    request = Mock(spec=Request)
    request.headers.get.return_value = None

    with pytest.raises(OAuthInvalidClientError) as exec_info:
        service.resolve(request)

    assert "Missing client certificate" in str(exec_info.value)
