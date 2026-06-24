import logging
from unittest.mock import Mock, patch

import pytest
from fastapi import Request

from app.logging.events import Log
from app.models.oin import Oin
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import ClientCertificateService

_LOGGER = "app.services.client_certificate"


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


def test_resolve_logs_ca_not_known_with_dn_fields(
    oauth_config: Mock, ca_service: Mock, caplog: pytest.LogCaptureFixture
) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    ca_service.get_pem_from_cert.return_value = ["pem"]
    ca_service.get_x509_from_pem.return_value = ["x509"]
    ca_service.is_server_certificate.return_value = False
    ca_service.get_issuer_dn.return_value = "CN=Some Issuer"
    ca_service.get_subject_dn.return_value = "CN=Some Subject"

    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        with pytest.raises(OAuthInvalidClientError):
            service.resolve(Mock())

    record = caplog.records[-1]
    assert record.event_id == Log.AUTH_CA_NOT_KNOWN.event_id  # type: ignore[attr-defined]
    assert record.cert_issuer_dn == "CN=Some Issuer"  # type: ignore[attr-defined]
    assert record.cert_subject_dn == "CN=Some Subject"  # type: ignore[attr-defined]


def test_resolve_logs_oin_validation_failed(
    oauth_config: Mock, ca_service: Mock, caplog: pytest.LogCaptureFixture
) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    ca_service.get_pem_from_cert.return_value = ["pem"]
    ca_service.get_x509_from_pem.return_value = ["x509"]
    ca_service.is_server_certificate.return_value = True
    ca_service.get_oin.return_value = None
    ca_service.get_serial_number.return_value = "not-a-valid-oin"

    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        with patch("app.services.client_certificate.generate_fingerprint", return_value="fp"):
            with pytest.raises(OAuthInvalidClientError):
                service.resolve(Mock())

    record = caplog.records[-1]
    assert record.event_id == Log.OIN_VALIDATION_FAILED.event_id  # type: ignore[attr-defined]
    assert record.oin_value_presented == "not-a-valid-oin"  # type: ignore[attr-defined]


def test_resolve_logs_invalid_request_on_parse_failure(
    oauth_config: Mock, ca_service: Mock, caplog: pytest.LogCaptureFixture
) -> None:
    service = ClientCertificateService(oauth_config, ca_service)
    ca_service.get_pem_from_cert.return_value = ["pem"]
    ca_service.get_x509_from_pem.return_value = []  # parse failure

    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        with pytest.raises(OAuthInvalidClientError):
            service.resolve(Mock())

    record = caplog.records[-1]
    assert record.event_id == Log.AUTH_INVALID_REQUEST.event_id  # type: ignore[attr-defined]
    assert record.error_reason == "certificate_parse_failed"  # type: ignore[attr-defined]
