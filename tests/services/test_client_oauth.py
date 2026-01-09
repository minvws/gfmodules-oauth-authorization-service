import base64
import datetime
import hashlib
from typing import Any, Dict
from unittest.mock import MagicMock, Mock, patch

import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException, Request

from app.config import ConfigClientOAuth
from app.services.client_oauth import (
    SSL_CLIENT_CERT_HEADER_NAME,
    SSL_CLIENT_VERIFY_HEADER_NAME,
    ClientOAuthService,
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
def mock_config():
    config = Mock(spec=ConfigClientOAuth)
    config.jwks_url = "https://auth.example.com/.well-known/jwks.json"
    config.audience = "https://api.example.com"
    config.issuer = "https://auth.example.com"
    return config


@pytest.fixture
def oauth_service(mock_config):
    return ClientOAuthService(mock_config)


@pytest.fixture
def valid_token(private_key, mock_config):
    now = datetime.datetime.now(datetime.UTC)
    claims = {
        "iss": mock_config.issuer,
        "aud": mock_config.audience,
        "sub": "user123",
        "exp": now + datetime.timedelta(hours=1),
        "iat": now,
        "scope": "read write",
        "cnf": {"x5t#S256": "test-fingerprint"},
    }

    return jwt.encode(claims, private_key, algorithm="RS256")


@pytest.fixture
def mock_request(certificate):
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

    request = Mock(spec=Request)
    request.headers = Mock()
    request.headers.get = Mock(
        side_effect=lambda key, default=None: {
            "authorization": "Bearer valid.token.here",
            SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
            SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
        }.get(key, default)
    )

    return request


@pytest.fixture
def certificate_fingerprint(certificate):
    cert_der = certificate.public_bytes(serialization.Encoding.DER)
    sha256_hash = hashlib.sha256(cert_der).digest()
    return base64.urlsafe_b64encode(sha256_hash).rstrip(b"=").decode()


class TestClientOAuthServiceInit:
    def test_init_stores_config(self, mock_config):
        service = ClientOAuthService(mock_config)
        assert service.config == mock_config


class TestVerify:
    @patch.object(ClientOAuthService, "_verify_token")
    @patch.object(ClientOAuthService, "_verify_mtls")
    def test_verify_success(self, mock_verify_mtls, mock_verify_token, oauth_service, mock_request):
        expected_claims = {"sub": "user123", "scope": "read"}
        mock_verify_token.return_value = expected_claims

        result = oauth_service.verify(mock_request)
        assert result == expected_claims
        mock_verify_token.assert_called_once_with("valid.token.here")
        mock_verify_mtls.assert_called_once_with(mock_request, expected_claims)

    def test_verify_missing_authorization_header(self, oauth_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value=None)

        with pytest.raises(HTTPException) as exc_info:
            oauth_service.verify(request)

        assert exc_info.value.status_code == 401
        assert "Missing or invalid Authorization header" in exc_info.value.detail

    def test_verify_invalid_authorization_header_format(self, oauth_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value="InvalidFormat token")

        with pytest.raises(HTTPException) as exc_info:
            oauth_service.verify(request)

        assert exc_info.value.status_code == 401
        assert "Missing or invalid Authorization header" in exc_info.value.detail

    def test_verify_empty_authorization_header(self, oauth_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value="")

        with pytest.raises(HTTPException) as exc_info:
            oauth_service.verify(request)

        assert exc_info.value.status_code == 401

    def test_verify_bearer_lowercase(self, oauth_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value="bearer valid.token.here")

        with patch.object(ClientOAuthService, "_verify_token") as mock_verify:
            with patch.object(ClientOAuthService, "_verify_mtls"):
                mock_verify.return_value = {"sub": "user123"}
                oauth_service.verify(request)

                mock_verify.assert_called_once_with("valid.token.here")

    def test_verify_bearer_mixed_case(self, oauth_service):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(return_value="BeArEr valid.token.here")

        with patch.object(ClientOAuthService, "_verify_token") as mock_verify:
            with patch.object(ClientOAuthService, "_verify_mtls"):
                mock_verify.return_value = {"sub": "user123"}
                oauth_service.verify(request)

                mock_verify.assert_called_once_with("valid.token.here")

    @patch.object(ClientOAuthService, "_verify_token")
    def test_verify_token_failure_propagates(self, mock_verify_token, oauth_service, mock_request):
        mock_verify_token.side_effect = HTTPException(status_code=401, detail="Invalid token")

        with pytest.raises(HTTPException) as exc_info:
            oauth_service.verify(mock_request)

        assert exc_info.value.status_code == 401
        assert "Invalid token" in exc_info.value.detail

    @patch.object(ClientOAuthService, "_verify_token")
    @patch.object(ClientOAuthService, "_verify_mtls")
    def test_verify_mtls_failure_propagates(self, mock_verify_mtls, mock_verify_token, oauth_service, mock_request):
        mock_verify_token.return_value = {"sub": "user123"}
        mock_verify_mtls.side_effect = HTTPException(status_code=401, detail="mTLS failed")

        with pytest.raises(HTTPException) as exc_info:
            oauth_service.verify(mock_request)

        assert exc_info.value.status_code == 401
        assert "mTLS failed" in exc_info.value.detail


class TestVerifyToken:
    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_success(self, mock_jwk_client_class, oauth_service, valid_token, private_key, mock_config):
        # Setup mock JWK client
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        result = oauth_service._verify_token(valid_token)
        assert result["sub"] == "user123"
        assert result["aud"] == mock_config.audience
        assert result["iss"] == mock_config.issuer
        assert "cnf" in result

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_expired(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        # Create expired token
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now - datetime.timedelta(hours=1),  # Expired
            "iat": now - datetime.timedelta(hours=2),
            "scope": "read",
            "cnf": {"x5t#S256": "fp"},
        }
        expired_token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        with pytest.raises(HTTPException) as exc_info:
            oauth_service._verify_token(expired_token)

        assert exc_info.value.status_code == 401
        assert "Invalid token" in exc_info.value.detail

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_invalid_audience(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": "https://wrong.example.com",  # Wrong audience
            "sub": "user123",
            "exp": now + datetime.timedelta(hours=1),
            "iat": now,
            "scope": "read",
            "cnf": {"x5t#S256": "fp"},
        }
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        with pytest.raises(HTTPException) as exc_info:
            oauth_service._verify_token(token)

        assert exc_info.value.status_code == 401

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_invalid_issuer(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": "https://wrong-issuer.example.com",  # Wrong issuer
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now + datetime.timedelta(hours=1),
            "iat": now,
            "scope": "read",
            "cnf": {"x5t#S256": "fp"},
        }
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        with pytest.raises(HTTPException) as exc_info:
            oauth_service._verify_token(token)

        assert exc_info.value.status_code == 401

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_missing_required_claims(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now + datetime.timedelta(hours=1),
            # Missing: iat, scope, cnf
        }
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        with pytest.raises(HTTPException) as exc_info:
            oauth_service._verify_token(token)

        assert exc_info.value.status_code == 401

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_invalid_signature(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now + datetime.timedelta(hours=1),
            "iat": now,
            "scope": "read",
            "cnf": {"x5t#S256": "fp"},
        }

        # Sign with one key
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Verify with different key
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = wrong_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        with pytest.raises(HTTPException) as exc_info:
            oauth_service._verify_token(token)

        assert exc_info.value.status_code == 401

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_jwk_client_uses_cache(self, mock_jwk_client_class, oauth_service, valid_token):
        mock_jwk_client = MagicMock()
        mock_jwk_client_class.return_value = mock_jwk_client

        try:
            oauth_service._verify_token(valid_token)
        except Exception:
            pass  # We don't care about the result, just the initialization

        mock_jwk_client_class.assert_called_once_with(oauth_service.config.jwks_url, cache_keys=True)

    @patch("app.services.client_oauth.PyJWKClient")
    def test_verify_token_with_leeway(self, mock_jwk_client_class, oauth_service, private_key, mock_config):
        # Create token that expired 20 seconds ago (within leeway)
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now - datetime.timedelta(seconds=20),
            "iat": now - datetime.timedelta(hours=1),
            "scope": "read",
            "cnf": {"x5t#S256": "fp"},
        }
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        # Should succeed due to 30 second leeway
        result = oauth_service._verify_token(token)
        assert result["sub"] == "user123"


class TestVerifyMtls:
    def test_verify_mtls_success(self, certificate, certificate_fingerprint):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": certificate_fingerprint}}

        # Should not raise
        ClientOAuthService._verify_mtls(request, claims)

    def test_verify_mtls_missing_certificate_header(self):
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS"}.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": "fp"}}

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401
        assert "Client certificate not presented" in exc_info.value.detail

    def test_verify_mtls_verification_failed(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "FAILED",
            }.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": "fp"}}

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401
        assert "verification failed" in exc_info.value.detail

    def test_verify_mtls_missing_cnf_claim(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims: Dict[str, Any] = {}

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401
        assert "Invalid token" in exc_info.value.detail

    def test_verify_mtls_missing_x5t_s256(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims: Dict[str, Any] = {"cnf": {}}  # cnf exists but no x5t#S256

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401

    def test_verify_mtls_fingerprint_mismatch(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": "wrong-fingerprint-value"}}

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401
        assert "Invalid token" in exc_info.value.detail

    def test_verify_mtls_cnf_not_dict(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims = {"cnf": "not-a-dict"}

        with pytest.raises(HTTPException) as exc_info:
            ClientOAuthService._verify_mtls(request, claims)

        assert exc_info.value.status_code == 401

    def test_verify_mtls_uses_timing_safe_comparison(self, certificate, certificate_fingerprint):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": certificate_fingerprint}}

        # Patch hmac.compare_digest to verify it's called
        with patch(
            "app.services.client_oauth.hmac.compare_digest", wraps=__import__("hmac").compare_digest
        ) as mock_compare:
            ClientOAuthService._verify_mtls(request, claims)

            mock_compare.assert_called_once()
            args = mock_compare.call_args[0]
            assert args[0] == certificate_fingerprint
            assert args[1] == certificate_fingerprint

    def test_verify_mtls_calculates_correct_fingerprint(self, certificate):
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()

        # Calculate expected fingerprint
        cert_der = certificate.public_bytes(serialization.Encoding.DER)
        sha256_hash = hashlib.sha256(cert_der).digest()
        expected_fp = base64.urlsafe_b64encode(sha256_hash).rstrip(b"=").decode()

        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        claims = {"cnf": {"x5t#S256": expected_fp}}

        # Should succeed
        ClientOAuthService._verify_mtls(request, claims)


class TestIntegration:
    @patch("app.services.client_oauth.PyJWKClient")
    def test_full_verification_flow(self, mock_jwk_client_class, oauth_service, private_key, certificate, mock_config):
        # Calculate certificate fingerprint
        cert_der = certificate.public_bytes(serialization.Encoding.DER)
        sha256_hash = hashlib.sha256(cert_der).digest()
        cert_fp = base64.urlsafe_b64encode(sha256_hash).rstrip(b"=").decode()

        # Create token with matching fingerprint
        now = datetime.datetime.now(datetime.UTC)
        claims = {
            "iss": mock_config.issuer,
            "aud": mock_config.audience,
            "sub": "user123",
            "exp": now + datetime.timedelta(hours=1),
            "iat": now,
            "scope": "read write",
            "cnf": {"x5t#S256": cert_fp},
        }
        token = jwt.encode(claims, private_key, algorithm="RS256")

        # Setup request with token and certificate
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
        request = Mock(spec=Request)
        request.headers = Mock()
        request.headers.get = Mock(
            side_effect=lambda key, default=None: {
                "authorization": f"Bearer {token}",
                SSL_CLIENT_CERT_HEADER_NAME: cert_pem,
                SSL_CLIENT_VERIFY_HEADER_NAME: "SUCCESS",
            }.get(key, default)
        )

        # Setup JWK client mock
        mock_jwk_client = MagicMock()
        mock_signing_key = MagicMock()
        mock_signing_key.key = private_key.public_key()
        mock_jwk_client.get_signing_key_from_jwt.return_value = mock_signing_key
        mock_jwk_client_class.return_value = mock_jwk_client

        # Verify
        result = oauth_service.verify(request)

        assert result["sub"] == "user123"
        assert result["scope"] == "read write"
        assert result["cnf"]["x5t#S256"] == cert_fp
