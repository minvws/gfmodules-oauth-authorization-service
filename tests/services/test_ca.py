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
from OpenSSL.crypto import X509, X509StoreContextError

from app.config import ConfigOAuth
from app.models.oin import Oin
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


def test_init_with_invalid_uzi_ca_path() -> None:
    config = Mock(spec=ConfigOAuth)
    config.oin_ca_cert = "/non/existent/path3.pem"

    with pytest.raises(Exception):  # OpenSSL will raise an error
        CaService(config)


def test_is_server_certificate_should_succeed(ca_service: Mock) -> None:
    ca_service._oin_store = Mock()
    x509_certs = ["some-x509-cert"]
    with patch("app.services.ca.crypto.X509StoreContext.verify_certificate", return_value=None) as mock_ctx_verify:
        actual = ca_service.is_server_certificate(x509_certs)

    assert actual is True
    mock_ctx_verify.assert_called_once()


def test_is_server_certificate_should_return_false_with_failed_verification(
    ca_service: Mock,
) -> None:
    ca_service._oin_store = Mock()
    x509_certs = ["some-broken-x509-cert"]
    with patch(
        "app.services.ca.crypto.X509StoreContext.verify_certificate",
    ) as mock_ctx_verify:
        mock_ctx_verify.side_effect = X509StoreContextError
        actual = ca_service.is_server_certificate(x509_certs)

    assert actual is False


def test_get_oin_should_succeed(ca_service: Mock) -> None:
    oin_value = b"00000001000000000001"
    oin = Oin(oin_value.decode())
    mock_leaf = Mock(spec=X509)
    mock_leaf.get_subject.return_value.get_components.return_value = [(b"serialNumber", oin_value)]

    actual = ca_service.get_oin(mock_leaf)

    assert actual == oin


def test_get_oin_should_return_none(ca_service: Mock) -> None:
    not_oin_value = b"123456"
    mock_leaf = Mock(spec=X509)
    mock_leaf.get_subject.return_value.get_components.return_value = [(b"serialNumber", not_oin_value)]

    actual = ca_service.get_oin(mock_leaf)

    assert actual is None


def test_get_serial_number_returns_raw_value(ca_service: Mock) -> None:
    mock_leaf = Mock(spec=X509)
    mock_leaf.get_subject.return_value.get_components.return_value = [(b"CN", b"x"), (b"serialNumber", b"123456")]

    assert ca_service.get_serial_number(mock_leaf) == "123456"


def test_get_serial_number_returns_none_when_absent(ca_service: Mock) -> None:
    mock_leaf = Mock(spec=X509)
    mock_leaf.get_subject.return_value.get_components.return_value = [(b"CN", b"x")]

    assert ca_service.get_serial_number(mock_leaf) is None


def test_get_issuer_and_subject_dn_format_components(ca_service: Mock) -> None:
    mock_leaf = Mock(spec=X509)
    mock_leaf.get_issuer.return_value.get_components.return_value = [(b"C", b"NL"), (b"CN", b"Issuer CA")]
    mock_leaf.get_subject.return_value.get_components.return_value = [(b"O", b"Org"), (b"CN", b"leaf")]

    assert ca_service.get_issuer_dn(mock_leaf) == "C=NL,CN=Issuer CA"
    assert ca_service.get_subject_dn(mock_leaf) == "O=Org,CN=leaf"
