import base64
import hashlib
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import Request

from app.mtls import (
    SSL_CLIENT_CERT_HEADER_NAME,
    SSL_CLIENT_VERIFY_HEADER_NAME,
    MtlsException,
    generate_fingerprint,
    get_mtls_fingerprint_s256,
)


@pytest.fixture
def sample_certificate():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "ZuidHolland"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Den Haag"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test bv"),
            x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .sign(private_key, hashes.SHA256(), default_backend())
    )

    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def mock_request_with_cert(sample_certificate):
    request = Mock(spec=Request)
    request.headers = {
        SSL_CLIENT_CERT_HEADER_NAME: sample_certificate.decode("ascii"),
        SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
    }
    return request


class TestGenerateFingerprint:
    def test_generate_fingerprint_valid_cert(self, sample_certificate):
        fingerprint = generate_fingerprint(sample_certificate)

        assert isinstance(fingerprint, str)
        assert len(fingerprint) > 0

        assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in fingerprint)
        assert not fingerprint.endswith("=")

    def test_generate_fingerprint_deterministic(self, sample_certificate):
        fingerprint1 = generate_fingerprint(sample_certificate)
        fingerprint2 = generate_fingerprint(sample_certificate)
        assert fingerprint1 == fingerprint2

    def test_generate_fingerprint_different_certs_different_fingerprints(self):
        cert1 = self._generate_cert_with_cn("test1.example.com")
        cert2 = self._generate_cert_with_cn("test2.example.com")

        fingerprint1 = generate_fingerprint(cert1)
        fingerprint2 = generate_fingerprint(cert2)
        assert fingerprint1 != fingerprint2

    def test_generate_fingerprint_invalid_pem(self):
        invalid_pem = b"not a valid certificate"

        with pytest.raises(Exception):  # Will raise ValueError or similar
            generate_fingerprint(invalid_pem)

    def test_generate_fingerprint_correct_length(self, sample_certificate):
        fingerprint = generate_fingerprint(sample_certificate)
        assert len(fingerprint) == 43

    def test_generate_fingerprint_matches_manual_calculation(self, sample_certificate):
        cert = x509.load_pem_x509_certificate(sample_certificate)
        der = cert.public_bytes(serialization.Encoding.DER)
        expected_digest = hashlib.sha256(der).digest()
        expected_fingerprint = base64.urlsafe_b64encode(expected_digest).decode("ascii").rstrip("=")

        actual_fingerprint = generate_fingerprint(sample_certificate)
        assert actual_fingerprint == expected_fingerprint

    @staticmethod
    def _generate_cert_with_cn(common_name: str) -> bytes:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .sign(private_key, hashes.SHA256(), default_backend())
        )
        return cert.public_bytes(serialization.Encoding.PEM)


class TestGetMtlsFingerprintS256:
    def test_get_fingerprint_success(self, mock_request_with_cert, sample_certificate):
        fingerprint = get_mtls_fingerprint_s256(mock_request_with_cert)

        assert isinstance(fingerprint, str)
        assert len(fingerprint) == 43

        expected_fingerprint = generate_fingerprint(sample_certificate)
        assert fingerprint == expected_fingerprint

    def test_missing_client_cert_header(self):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS"}

        with pytest.raises(MtlsException) as exc_info:
            get_mtls_fingerprint_s256(request)

        assert "Missing client certificate" in str(exc_info.value)

    def test_missing_verify_header(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: sample_certificate.decode("ascii")}

        with pytest.raises(MtlsException) as exc_info:
            get_mtls_fingerprint_s256(request)

        assert "Missing client certificate verification header" in str(exc_info.value)

    def test_verification_failed(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = {
            SSL_CLIENT_CERT_HEADER_NAME: sample_certificate.decode("ascii"),
            SSL_CLIENT_VERIFY_HEADER_NAME: "FAILED",
        }

        with pytest.raises(MtlsException) as exc_info:
            get_mtls_fingerprint_s256(request)

        assert "Client certificate verification failed" in str(exc_info.value)

    def test_verification_none(self, sample_certificate):
        request = Mock(spec=Request)
        request.headers = {
            SSL_CLIENT_CERT_HEADER_NAME: sample_certificate.decode("ascii"),
            SSL_CLIENT_VERIFY_HEADER_NAME: "NONE",
        }

        with pytest.raises(MtlsException) as exc_info:
            get_mtls_fingerprint_s256(request)

        assert "Client certificate verification failed" in str(exc_info.value)

    def test_invalid_certificate_format(self):
        request = Mock(spec=Request)
        request.headers = {
            SSL_CLIENT_CERT_HEADER_NAME: "invalid certificate data",
            SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
        }

        with pytest.raises(Exception):  # Will raise from cryptography library
            get_mtls_fingerprint_s256(request)

    def test_empty_certificate(self):
        request = Mock(spec=Request)
        request.headers = {SSL_CLIENT_CERT_HEADER_NAME: "", SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS"}

        with pytest.raises(Exception):
            get_mtls_fingerprint_s256(request)
