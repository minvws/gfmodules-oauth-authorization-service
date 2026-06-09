import base64
import datetime
import time
from unittest.mock import Mock

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import Request

from app.services.jwt import (
    JwtService,
)


@pytest.fixture
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())


@pytest.fixture
def certificate(private_key):
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Zuid Holland"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Den Haag"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Corp"),
            x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .sign(private_key, hashes.SHA256(), default_backend())
    )

    return cert


@pytest.fixture
def ca_cert_and_key():
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Test CA Root"),
        ]
    )

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256(), default_backend())
    )

    return ca_cert, ca_key


@pytest.fixture
def signed_certificate(ca_cert_and_key):
    ca_cert, ca_key = ca_cert_and_key

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "NL"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, "signed.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    return cert, leaf_key


@pytest.fixture
def jwt_token(private_key, certificate):
    now = int(time.time())

    cert_der = certificate.public_bytes(serialization.Encoding.DER)
    x5c = [base64.b64encode(cert_der).decode("ascii").rstrip("=")]

    # Create JWT claims
    claims = {
        "iss": "test-issuer",
        "aud": "https://test.example.com/token",
        "exp": now + 3600,
        "iat": now,
        "jti": "unique-jti-123",
        "scope": "epd:read epd:write",
        "target_audience": "test-target",
        "cnf": {"x5t#S256": "test-fingerprint-value"},
    }

    # Sign JWT
    token = jwt.encode(claims, private_key, algorithm="RS256", headers={"x5c": x5c})

    return token


@pytest.fixture
def mock_request():
    request = Mock(spec=Request)
    request.url.path = "/token"
    request.headers = {}
    return request


@pytest.fixture
def jwt_service():
    return JwtService(
        expected_audience="https://test.example.com/token",
        allowed_scopes=["scope1", "scope2", "scope3"],
        allowed_audiences=["audience1", "audience2", "audience3"],
    )


class TestJwtServiceInit:
    def test_init_without_ca_certs(self):
        service = JwtService(expected_audience="https://test.example.com/token")
        assert service.x5c_ca_certs is None

    def test_init_with_ca_certs(self):
        service = JwtService(
            expected_audience="https://test.example.com/token",
            x5c_ca_certs="/path/to/ca.pem",
        )
        assert service.x5c_ca_certs == "/path/to/ca.pem"


class TestValidateScope:
    def test_validate_single_allowed_scope(self, jwt_service):
        assert jwt_service.validate_scope("scope1") is True

    def test_validate_multiple_allowed_scopes(self, jwt_service):
        assert jwt_service.validate_scope("scope1 scope2") is True
        assert jwt_service.validate_scope("scope1 scope3") is True

    def test_validate_all_allowed_scopes(self, jwt_service):
        assert jwt_service.validate_scope("scope1 scope2 scope3") is True

    def test_validate_invalid_scope(self, jwt_service):
        assert jwt_service.validate_scope("invalid:scope") is False

    def test_validate_mixed_valid_invalid_scopes(self, jwt_service):
        assert jwt_service.validate_scope("epd:read invalid:scope") is False

    def test_validate_none_scope(self, jwt_service):
        assert jwt_service.validate_scope(None) is False

    def test_validate_empty_scope(self, jwt_service):
        assert jwt_service.validate_scope("") is False

    def test_validate_whitespace_only_scope(self, jwt_service):
        assert jwt_service.validate_scope("   ") is False


class TestValidateAudience:
    def test_validate_allowed_audience(self, jwt_service):
        assert jwt_service.validate_audience("audience1") is True

    def test_validate_another_allowed_audience(self, jwt_service):
        assert jwt_service.validate_audience("audience2") is True

    def test_validate_disallowed_audience(self, jwt_service):
        assert jwt_service.validate_audience("https://evil.example.com") is False

    def test_validate_audience_when_not_configured(self):
        service = JwtService(expected_audience="https://test.example.com/token")
        assert service.validate_audience("anything") is True
