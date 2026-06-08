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

from app.config import ConfigOAuth
from app.services.ca import (
    SSL_CLIENT_CERT_HEADER_NAME,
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
    ca_cert, _ca_key = sample_ca_cert

    # Write CA certificate to temporary files
    oin_ca_file = tmp_path / "oin_ca.pem"

    ca_pem: bytes = ca_cert.public_bytes(Encoding.PEM)
    oin_ca_file.write_bytes(ca_pem)

    config = Mock(spec=ConfigOAuth)
    config.oin_ca_cert = str(oin_ca_file)

    return config


@pytest.fixture
def ca_service(mock_config):
    return CaService(mock_config)


@pytest.fixture
def mock_request_with_cert(sample_certificate):
    request = Mock(spec=Request)
    request.headers = {SSL_CLIENT_CERT_HEADER_NAME: sample_certificate}
    return request


@pytest.fixture
def mock_request_with_signed_cert(signed_certificate):
    # Remove newlines from cert
    request = Mock(spec=Request)
    request.headers = {SSL_CLIENT_CERT_HEADER_NAME: signed_certificate.strip("\n")}
    return request


class TestCaServiceInit:
    def test_init_with_invalid_uzi_ca_path(self):
        config = Mock(spec=ConfigOAuth)
        config.uzi_ca_cert = "/non/existent/path.pem"
        config.oin_ca_cert = "/non/existent/path3.pem"

        with pytest.raises(Exception):  # OpenSSL will raise an error
            CaService(config)


class TestGetPemFromRequest:
    def test_get_pem_with_valid_cert(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: sample_certificate}

        result = CaService.get_pem_from_request(request)

        assert result is not None
        assert len(result) == 1
        assert "-----BEGIN CERTIFICATE-----" in result[0]
        assert "-----END CERTIFICATE-----" in result[0]

    def test_get_pem_missing_cert_header(self):
        request = Mock(spec=Request)
        request.headers = {}

        result = CaService.get_pem_from_request(request)

        assert result == []

    def test_get_pem_reformats_single_line_cert(self):
        single_line_cert = (
            "-----BEGIN CERTIFICATE-----MIIDXTCCAkWgAwIBAgIJAKL0UG+---MORE CERT DATA--------END CERTIFICATE-----"
        )

        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: single_line_cert}

        result = CaService.get_pem_from_request(request)

        assert result is not None
        assert len(result) == 1

        # Check that newlines are added
        assert result[0].startswith("-----BEGIN CERTIFICATE-----\n")
        assert result[0].endswith("\n-----END CERTIFICATE-----")

    def test_get_pem_empty_cert(self):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: ""}

        result = CaService.get_pem_from_request(request)

        assert result == []

    @patch("app.services.ca.logger")
    def test_get_pem_logs_debug_on_failure(self, mock_logger):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: None}

        CaService.get_pem_from_request(request)

        mock_logger.debug.assert_called_once()
        assert "client certificate not found or verification failed" in mock_logger.debug.call_args[0][0]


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
    common_name: str,
    serial: int,
    issuer_cert: x509.Certificate,
    issuer_key: rsa.RSAPrivateKey,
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
