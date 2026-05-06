import base64
import datetime
import time
from typing import Any, Dict
from unittest.mock import Mock, patch

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import Request

from app.mtls import MtlsException
from app.services.jwt import (
    JsonCertificateException,
    JsonException,
    JsonExpiredException,
    JsonInvalidAudienceException,
    JsonInvalidScopeException,
    JsonInvalidSignatureException,
    JsonReplayException,
    JwtService,
    _b64decode_no_padding,
    _cleanup_seen_jti,
    _seen_jti,
    mark_jti_or_reject,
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
    request.url = "https://test.example.com/token"
    request.headers = {}
    return request


@pytest.fixture
def jwt_service():
    return JwtService(
        expected_audience="https://test.example.com/token",
        allowed_scopes=["scope1", "scope2", "scope3"],
        allowed_audiences=["audience1", "audience2", "audience3"],
    )


@pytest.fixture(autouse=True)
def clear_seen_jti():
    _seen_jti.clear()
    yield
    _seen_jti.clear()


class TestJwtServiceInit:
    def test_init_without_ca_certs(self):
        service = JwtService(expected_audience="https://test.example.com/token")
        assert service.x5c_ca_certs is None

    def test_init_with_ca_certs(self):
        service = JwtService(expected_audience="https://test.example.com/token", x5c_ca_certs="/path/to/ca.pem")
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


class TestB64DecodeNoPadding:
    def test_decode_with_no_padding_needed(self):
        data = "AQIDBA"
        result = _b64decode_no_padding(data)
        assert isinstance(result, bytes)

    def test_decode_with_padding_needed(self):
        original = base64.b64encode(b"test data").decode("ascii").rstrip("=")
        result = _b64decode_no_padding(original)
        assert result == b"test data"

    def test_decode_already_padded(self):
        data = base64.b64encode(b"test").decode("ascii")
        result = _b64decode_no_padding(data)
        assert result == b"test"


class TestJtiTracking:
    def test_mark_jti_or_reject_first_time(self):
        now = int(time.time())
        exp = now + 3600

        result = mark_jti_or_reject("test-jti-1", exp)
        assert result is True
        assert "test-jti-1" in _seen_jti
        assert _seen_jti["test-jti-1"] == exp

    def test_mark_jti_or_reject_duplicate(self):
        now = int(time.time())
        exp = now + 3600

        mark_jti_or_reject("test-jti-2", exp)
        result = mark_jti_or_reject("test-jti-2", exp)
        assert result is False

    def test_cleanup_seen_jti_removes_expired(self):
        now = int(time.time())

        _seen_jti["expired-jti"] = now - 100
        _seen_jti["valid-jti"] = now + 3600

        _cleanup_seen_jti(now)
        assert "expired-jti" not in _seen_jti
        assert "valid-jti" in _seen_jti

    def test_mark_jti_cleans_up_expired(self):
        now = int(time.time())

        _seen_jti["old-jti"] = now - 100

        mark_jti_or_reject("new-jti", now + 3600)
        assert "old-jti" not in _seen_jti
        assert "new-jti" in _seen_jti


class TestExtractCnfFingerprint:
    def test_extract_valid_fingerprint(self, jwt_service):
        claims = {"cnf": {"x5t#S256": "test-fingerprint"}}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result == "test-fingerprint"

    def test_extract_missing_cnf(self, jwt_service):
        claims: Dict[str, Any] = {}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result is None

    def test_extract_cnf_not_dict(self, jwt_service):
        claims: Dict[str, Any] = {"cnf": "not-a-dict"}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result is None

    def test_extract_missing_x5t_s256(self, jwt_service):
        claims: Dict[str, Any] = {"cnf": {}}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result is None

    def test_extract_x5t_s256_not_string(self, jwt_service):
        claims = {"cnf": {"x5t#S256": 123}}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result is None

    def test_extract_x5t_s256_empty_string(self, jwt_service):
        claims = {"cnf": {"x5t#S256": ""}}

        result = jwt_service._extract_cnf_fingerprint(claims)
        assert result is None


class TestValidateMtlsAndChain:
    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_missing_mtls_fingerprint(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.side_effect = MtlsException("Missing")

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._validate_mtls_and_chain("valid.jwt.token", mock_request)

        assert "mTLS certificate fingerprint missing" in str(exc_info.value)

    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_invalid_jwt_format(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "test-fingerprint"

        with pytest.raises(JsonException) as exc_info:
            jwt_service._validate_mtls_and_chain("invalid-jwt", mock_request)

        assert "Invalid or missing JWT" in str(exc_info.value)

    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_missing_jwt(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "test-fingerprint"

        with pytest.raises(JsonException) as exc_info:
            jwt_service._validate_mtls_and_chain(None, mock_request)

        assert "Invalid or missing JWT" in str(exc_info.value)

    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    @patch.object(JwtService, "_verify_chain_from_x5c")
    def test_validate_untrusted_chain(self, mock_verify, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "test-fingerprint"
        mock_verify.side_effect = Exception("Chain verification failed")

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._validate_mtls_and_chain("valid.jwt.token", mock_request)

        assert "untrusted" in str(exc_info.value)


class TestValidateClaims:
    def test_validate_valid_claims(self, jwt_service, private_key):
        now = int(time.time())
        claims = {
            "aud": "https://test.example.com/token",
            "exp": now + 3600,
            "iat": now,
            "scope": "epd:read",
            "target_audience": "test",
        }

        token = jwt.encode(claims, private_key, algorithm="RS256")
        cert = Mock()
        cert.public_key.return_value = private_key.public_key()

        result = jwt_service._validate_claims(cert, token)
        assert result["aud"] == "https://test.example.com/token"
        assert result["scope"] == "epd:read"

    def test_validate_expired_token(self, jwt_service, private_key, mock_request):
        now = int(time.time())
        claims = {
            "aud": "https://test.example.com/token",
            "exp": now - 3600,  # Expired
            "iat": now - 7200,
            "scope": "epd:read",
            "target_audience": "test",
        }

        token = jwt.encode(claims, private_key, algorithm="RS256")
        cert = Mock()
        cert.public_key.return_value = private_key.public_key()

        with pytest.raises(JsonExpiredException) as exc_info:
            jwt_service._validate_claims(cert, token)

        assert "expired" in str(exc_info.value).lower()

    def test_validate_invalid_audience(self, jwt_service, private_key, mock_request):
        now = int(time.time())
        claims = {
            "aud": "https://wrong.example.com/token",
            "exp": now + 3600,
            "iat": now,
            "scope": "epd:read",
            "target_audience": "test",
        }

        token = jwt.encode(claims, private_key, algorithm="RS256")
        cert = Mock()
        cert.public_key.return_value = private_key.public_key()

        with pytest.raises(JsonInvalidAudienceException) as exc_info:
            jwt_service._validate_claims(cert, token)

        assert "aud mismatch" in str(exc_info.value)

    def test_validate_invalid_signature(self, jwt_service, private_key, mock_request):
        now = int(time.time())
        claims = {
            "aud": "https://test.example.com/token",
            "exp": now + 3600,
            "iat": now,
            "scope": "epd:read",
            "target_audience": "test",
        }

        # Sign with one key, verify with another
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        token = jwt.encode(claims, private_key, algorithm="RS256")
        cert = Mock()
        cert.public_key.return_value = wrong_key.public_key()

        with pytest.raises(JsonInvalidSignatureException) as exc_info:
            jwt_service._validate_claims(cert, token)

        assert "signature invalid" in str(exc_info.value).lower()

    def test_validate_missing_required_claims(self, jwt_service, private_key, mock_request):
        now = int(time.time())
        claims = {
            "aud": "https://test.example.com/token",
            "exp": now + 3600,
            # Missing: iat, scope, target_audience
        }

        token = jwt.encode(claims, private_key, algorithm="RS256")
        cert = Mock()
        cert.public_key.return_value = private_key.public_key()

        with pytest.raises(JsonException):
            jwt_service._validate_claims(cert, token)


class TestValidateReplay:
    def test_validate_replay_first_use(self, jwt_service):
        claims = {"jti": "unique-jti-789", "exp": int(time.time()) + 3600}
        jwt_service._validate_replay(claims)

    def test_validate_replay_duplicate_jti(self, jwt_service):
        exp = int(time.time()) + 3600
        claims = {"jti": "duplicate-jti-456", "exp": exp}

        jwt_service._validate_replay(claims)

        with pytest.raises(JsonReplayException) as exc_info:
            jwt_service._validate_replay(claims)

        assert "replay detected" in str(exc_info.value).lower()


class TestValidateFingerprint:
    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_matching_fingerprints(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "matching-fingerprint"
        claims = {"cnf": {"x5t#S256": "matching-fingerprint"}}
        jwt_service._validate_fingerprint(claims, mock_request)

    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_missing_jwt_fingerprint(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "mtls-fingerprint"
        claims: Dict[str, Any] = {}

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._validate_fingerprint(claims, mock_request)

        assert "missing cnf.x5t#s256" in str(exc_info.value).lower()

    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    def test_validate_mismatched_fingerprints(self, mock_get_mtls, jwt_service, mock_request):
        mock_get_mtls.return_value = "mtls-fingerprint"
        claims = {"cnf": {"x5t#S256": "different-fingerprint"}}

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._validate_fingerprint(claims, mock_request)

        assert "does not match" in str(exc_info.value).lower()


class TestValidateScopeMethod:
    def test_validate_valid_scope(self, jwt_service):
        jwt_service._validate_scope("scope1 scope3")

    def test_validate_invalid_scope(self, jwt_service):
        with pytest.raises(JsonInvalidScopeException) as exc_info:
            jwt_service._validate_scope("invalid:scope")

        assert "invalid scope" in str(exc_info.value).lower()

    def test_validate_invalid_scope_in_list(self, jwt_service):
        with pytest.raises(JsonInvalidScopeException) as exc_info:
            jwt_service._validate_scope("scope1 invalid:scope scope3")

        assert "invalid scope" in str(exc_info.value).lower()


class TestVerifyChainFromX5c:
    def test_verify_missing_x5c_header(self, jwt_service, private_key, ca_cert_and_key, tmp_path):
        claims = {"test": "data"}
        token = jwt.encode(claims, private_key, algorithm="RS256")

        ca_cert = ca_cert_and_key[0]
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._verify_chain_from_x5c(token, ca_bundle_path=ca_file)

        assert "no x5c chain" in str(exc_info.value).lower()

    def test_verify_invalid_x5c_format(self, jwt_service, private_key, ca_cert_and_key, tmp_path):
        claims = {"test": "data"}
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"x5c": "not-a-list"})

        ca_cert = ca_cert_and_key[0]
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._verify_chain_from_x5c(token, ca_bundle_path=ca_file)

        assert "no x5c chain" in str(exc_info.value).lower()

    def test_verify_empty_x5c_list(self, jwt_service, private_key, ca_cert_and_key, tmp_path):
        claims = {"test": "data"}
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"x5c": []})

        ca_cert = ca_cert_and_key[0]
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        with pytest.raises(JsonCertificateException) as exc_info:
            jwt_service._verify_chain_from_x5c(token, ca_bundle_path=ca_file)

        assert "no x5c chain" in str(exc_info.value).lower()

    def test_verify_chain_verification_failure(self, jwt_service, ca_cert_and_key, certificate, private_key, tmp_path):
        cert_der = certificate.public_bytes(serialization.Encoding.DER)
        x5c = [base64.b64encode(cert_der).decode("ascii").rstrip("=")]

        claims = {"test": "data"}
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"x5c": x5c})

        ca_cert = ca_cert_and_key[0]
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        with pytest.raises(JsonCertificateException):
            jwt_service._verify_chain_from_x5c(token, ca_bundle_path=str(ca_file))  # Pass CA certs for verification

    def test_verify_chain_verification_success(
        self, jwt_service, ca_cert_and_key, signed_certificate, private_key, tmp_path
    ):
        cert_der = signed_certificate[0].public_bytes(serialization.Encoding.DER)
        x5c = [base64.b64encode(cert_der).decode("ascii").rstrip("=")]

        claims = {"test": "data"}
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"x5c": x5c})

        ca_cert = ca_cert_and_key[0]
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        jwt_service._verify_chain_from_x5c(token, ca_bundle_path=str(ca_file))  # Pass CA certs for verification


class TestValidateFullFlow:
    @patch("app.services.jwt.get_mtls_fingerprint_s256")
    @patch.object(JwtService, "_verify_chain_from_x5c")
    def test_validate_success(
        self,
        mock_verify,
        mock_get_mtls,
        jwt_service,
        private_key,
        certificate,
        mock_request,
    ):
        now = int(time.time())

        mock_get_mtls.return_value = "test-fingerprint"
        mock_verify.return_value = certificate  # certificate must match private_key

        jwt_service.x5c_ca_certs = [certificate]

        claims = {
            "aud": "https://test.example.com/token",
            "exp": now + 3600,
            "iat": now,
            "jti": "unique-jti-full-flow",
            "scope": "scope1",
            "target_audience": "audience1",
            "cnf": {"x5t#S256": "test-fingerprint"},
        }

        token = jwt.encode(claims, private_key, algorithm="RS256")

        result = jwt_service.validate(token, mock_request)

        assert result["aud"] == "https://test.example.com/token"
        assert result["scope"] == "scope1"
