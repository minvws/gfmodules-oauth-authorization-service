import datetime
from unittest.mock import Mock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import BasicConstraints, KeyUsage
from cryptography.x509.oid import NameOID
from fastapi import Request
from OpenSSL import crypto

from app.config import ConfigOAuth
from app.services.ca import (
    SSL_CLIENT_CERT_HEADER_NAME,
    SSL_CLIENT_VERIFY_HEADER_NAME,
    CaService,
)


@pytest.fixture
def sample_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid-Holland"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Den Haag"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Organization"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Test Unit"),
            x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1000)
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )

    return cert.public_bytes(Encoding.PEM).decode("ascii")


@pytest.fixture
def sample_ca_cert():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid Holland"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test CA Root"),
        ]
    )

    now = datetime.datetime.now(datetime.UTC)

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)  # self-signed root
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=10 * 365))
        .add_extension(BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    return ca_cert, ca_key


@pytest.fixture
def signed_certificate(sample_ca_cert):
    ca_cert, ca_key = sample_ca_cert

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid Holland"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Den Haag"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Organization"),
            x509.NameAttribute(NameOID.COMMON_NAME, "signed.example.com"),
        ]
    )

    now = datetime.datetime.now(datetime.UTC)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)  # signed by CA
        .public_key(key.public_key())
        .serial_number(2000)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        # leaf cert constraints are usually nice to include:
        .add_extension(BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    return cert.public_bytes(Encoding.PEM).decode("ascii")


@pytest.fixture
def mock_config(tmp_path, sample_ca_cert):
    ca_cert, ca_key = sample_ca_cert

    # Write CA certificate to temporary files
    uzi_ca_file = tmp_path / "uzi_ca.pem"
    ldn_ca_file = tmp_path / "ldn_ca.pem"

    ca_pem: bytes = ca_cert.public_bytes(Encoding.PEM)
    uzi_ca_file.write_bytes(ca_pem)
    ldn_ca_file.write_bytes(ca_pem)

    config = Mock(spec=ConfigOAuth)
    config.uzi_ca_cert = str(uzi_ca_file)
    config.ldn_ca_cert = str(ldn_ca_file)

    return config


@pytest.fixture
def ca_service(mock_config):
    return CaService(mock_config)


@pytest.fixture
def mock_request_with_cert(sample_certificate):
    request = Mock(spec=Request)
    request.headers = Mock()
    request.headers.get = Mock(
        side_effect=lambda key: {
            SSL_CLIENT_CERT_HEADER_NAME: sample_certificate,
            SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
        }.get(key)
    )
    return request


@pytest.fixture
def mock_request_with_signed_cert(signed_certificate):
    # Remove newlines from cert
    print(signed_certificate)

    request = Mock(spec=Request)
    request.headers = Mock()
    request.headers.get = Mock(
        side_effect=lambda key: {
            SSL_CLIENT_CERT_HEADER_NAME: signed_certificate.strip("\n"),
            SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
        }.get(key)
    )
    return request


class TestCaServiceInit:
    def test_init_loads_uzi_ca_cert(self, mock_config):
        service = CaService(mock_config)
        assert service._uzi_store is not None
        assert isinstance(service._uzi_store, crypto.X509Store)

    def test_init_loads_ldn_ca_cert(self, mock_config):
        service = CaService(mock_config)
        assert service._ldn_store is not None
        assert isinstance(service._ldn_store, crypto.X509Store)

    def test_init_with_invalid_uzi_ca_path(self):
        config = Mock(spec=ConfigOAuth)
        config.uzi_ca_cert = "/non/existent/path.pem"
        config.ldn_ca_cert = "/non/existent/path2.pem"

        with pytest.raises(Exception):  # OpenSSL will raise an error
            CaService(config)


class TestGetPemFromRequest:
    def test_get_pem_with_valid_cert(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: sample_certificate,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key)
        )

        result = CaService.get_pem_from_request(request)

        assert result is not None
        assert "-----BEGIN CERTIFICATE-----" in result
        assert "-----END CERTIFICATE-----" in result

    def test_get_pem_missing_cert_header(self):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(side_effect=lambda key: {SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS"}.get(key))

        result = CaService.get_pem_from_request(request)

        assert result is None

    def test_get_pem_missing_verify_header(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(side_effect=lambda key: {SSL_CLIENT_CERT_HEADER_NAME: sample_certificate}.get(key))

        result = CaService.get_pem_from_request(request)

        assert result is None

    def test_get_pem_verify_failed(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: sample_certificate,
                SSL_CLIENT_VERIFY_HEADER_NAME: "FAILED",
            }.get(key)
        )

        result = CaService.get_pem_from_request(request)

        assert result is None

    def test_get_pem_verify_none(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: sample_certificate,
                SSL_CLIENT_VERIFY_HEADER_NAME: "NONE",
            }.get(key)
        )

        result = CaService.get_pem_from_request(request)

        assert result is None

    def test_get_pem_reformats_single_line_cert(self):
        single_line_cert = (
            "-----BEGIN CERTIFICATE-----MIIDXTCCAkWgAwIBAgIJAKL0UG+---MORE CERT DATA--------END CERTIFICATE-----"
        )

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: single_line_cert,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key)
        )

        result = CaService.get_pem_from_request(request)

        assert result is not None
        # Check that newlines are added
        assert result.startswith("-----BEGIN CERTIFICATE-----\n")
        assert result.endswith("\n-----END CERTIFICATE-----")

    def test_get_pem_empty_cert(self):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {SSL_CLIENT_CERT_HEADER_NAME: "", SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS"}.get(key)
        )

        result = CaService.get_pem_from_request(request)

        assert result is None

    @patch("app.services.ca.logger")
    def test_get_pem_logs_debug_on_failure(self, mock_logger):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value=None)

        CaService.get_pem_from_request(request)

        mock_logger.debug.assert_called_once()
        assert "Client certificate not found or verification failed" in mock_logger.debug.call_args[0][0]


class TestIsUziServerCertificate:
    def test_is_uzi_cert_with_signed_certificate(self, ca_service, mock_request_with_signed_cert):
        result = ca_service.is_uzi_server_certificate(mock_request_with_signed_cert)
        assert result is True

    def test_is_uzi_cert_with_self_signed_certificate(self, ca_service, mock_request_with_cert):
        result = ca_service.is_uzi_server_certificate(mock_request_with_cert)
        assert result is False

    def test_is_uzi_cert_missing_certificate(self, ca_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value=None)

        result = ca_service.is_uzi_server_certificate(request)
        assert result is False

    def test_is_uzi_cert_with_invalid_pem(self, ca_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: "invalid pem data",
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key)
        )

        # Should raise an exception when trying to load invalid certificate
        with pytest.raises(Exception):
            ca_service.is_uzi_server_certificate(request)

    def test_is_uzi_cert_verification_exception(self, ca_service, mock_request_with_cert):
        result = ca_service.is_uzi_server_certificate(mock_request_with_cert)
        assert result is False


class TestIsLdnServerCertificate:
    def test_is_ldn_cert_with_signed_certificate(self, ca_service, mock_request_with_signed_cert):
        result = ca_service.is_ldn_server_certificate(mock_request_with_signed_cert)
        assert result is True

    def test_is_ldn_cert_with_self_signed_certificate(self, ca_service, mock_request_with_cert):
        result = ca_service.is_ldn_server_certificate(mock_request_with_cert)
        assert result is False

    def test_is_ldn_cert_missing_certificate(self, ca_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value=None)

        result = ca_service.is_ldn_server_certificate(request)
        assert result is False

    def test_is_ldn_cert_with_invalid_pem(self, ca_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: "invalid pem data",
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key)
        )

        # Should raise an exception when trying to load invalid certificate
        with pytest.raises(Exception):
            ca_service.is_ldn_server_certificate(request)

    def test_is_ldn_cert_verification_exception(self, ca_service, mock_request_with_cert):
        result = ca_service.is_ldn_server_certificate(mock_request_with_cert)
        assert result is False


def _make_ca(common_name: str, serial: int) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)  # self-signed
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=10 * 365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert, key


def _make_leaf(
    common_name: str, serial: int, issuer_cert: x509.Certificate, issuer_key: rsa.RSAPrivateKey
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=issuer_key, algorithm=hashes.SHA256())
    )
    return cert, key


class TestCaServiceIntegration:
    def test_different_cas_for_uzi_and_ldn(self, tmp_path):
        # Create two different CA certs
        uzi_ca_cert, uzi_ca_key = _make_ca("UZI CA", serial=1)
        ldn_ca_cert, ldn_ca_key = _make_ca("LDN CA", serial=2)

        # Write CA certificates to files
        uzi_ca_file = tmp_path / "uzi_ca.pem"
        ldn_ca_file = tmp_path / "ldn_ca.pem"
        uzi_ca_file.write_bytes(uzi_ca_cert.public_bytes(Encoding.PEM))
        ldn_ca_file.write_bytes(ldn_ca_cert.public_bytes(Encoding.PEM))

        # Create config
        config = Mock(spec=ConfigOAuth)
        config.uzi_ca_cert = str(uzi_ca_file)
        config.ldn_ca_cert = str(ldn_ca_file)

        # Create service
        service = CaService(config)

        # Generate a certificate signed by UZI CA
        uzi_leaf_cert, _uzi_leaf_key = _make_leaf(
            "UZI Cert", serial=100, issuer_cert=uzi_ca_cert, issuer_key=uzi_ca_key
        )

        # Create request with UZI-signed certificate
        uzi_pem = uzi_leaf_cert.public_bytes(Encoding.PEM).decode("ascii")
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key: {
                SSL_CLIENT_CERT_HEADER_NAME: uzi_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key)
        )

        # Verify that it's recognized as UZI but not LDN
        assert service.is_uzi_server_certificate(request) is True
        assert service.is_ldn_server_certificate(request) is False
