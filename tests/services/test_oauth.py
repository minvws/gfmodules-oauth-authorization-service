import hashlib
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, Mock

import jwt
import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import ConfigOAuth
from app.db.db import Database
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.db.repository.oauth_refresh_repository import OAuthRefreshRepository
from app.models.oin import Oin
from app.models.token_grants import ExtraClaims
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthError, OAuthInvalidClientError, OAuthInvalidRequestError
from app.services.jwks import JwksService
from app.services.oauth import OAuthService, generate_string


@pytest.fixture
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())


@pytest.fixture
def mock_database():
    mock_db = Mock(spec=Database)

    session = MagicMock()
    cm = MagicMock()
    cm.__enter__.return_value = session
    cm.__exit__.return_value = False
    mock_db.get_db_session.return_value = cm

    return mock_db


@pytest.fixture
def mock_config():
    config = Mock(spec=ConfigOAuth)
    config.base_url = "auth.example.com"
    config.access_token_lifetime_seconds = 3600
    config.refresh_token_lifetime_seconds = 86400
    return config


@pytest.fixture
def mock_jwks_service(private_key):
    jwks_service = Mock(spec=JwksService)
    jwks_service.get_active_kid.return_value = "key1"
    jwks_service.get_private_key.return_value = private_key
    return jwks_service


@pytest.fixture
def oauth_service(mock_database, mock_config, mock_jwks_service):
    return OAuthService(mock_database, mock_config, mock_jwks_service)


@pytest.fixture
def mock_session_and_repo(mock_database):
    mock_session = MagicMock()
    mock_repo = Mock(spec=OAuthRefreshRepository)
    mock_session.get_repository.return_value = mock_repo
    mock_database.get_db_session.return_value.__enter__.return_value = mock_session
    mock_database.get_db_session.return_value.__exit__.return_value = None
    return mock_session, mock_repo


class TestOAuthServiceInit:
    def test_init_stores_database(self, mock_database, mock_config, mock_jwks_service):
        service = OAuthService(mock_database, mock_config, mock_jwks_service)
        assert service.database == mock_database

    def test_init_stores_config(self, mock_database, mock_config, mock_jwks_service):
        service = OAuthService(mock_database, mock_config, mock_jwks_service)
        assert service.config == mock_config

    def test_init_stores_jwks_service(self, mock_database, mock_config, mock_jwks_service):
        service = OAuthService(mock_database, mock_config, mock_jwks_service)
        assert service.jwks_service is mock_jwks_service


class TestGenerateTokens:
    def test_generate_tokens_success(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        ura_number = UraNumber("12345678")
        target_aud = "https://api.example.com"
        scopes = "epd:read epd:write"
        fingerprint = "test-fingerprint-123"
        access_token, refresh_token = oauth_service.generate_tokens(
            ura_number=ura_number,
            target_aud=target_aud,
            scopes=scopes,
            fingerprint=fingerprint,
        )

        # Verify access token
        assert isinstance(access_token, str)
        assert len(access_token) > 0

        # Verify refresh token format
        assert isinstance(refresh_token, str)
        assert refresh_token.startswith("gfr_v1_")
        assert len(refresh_token) == len("gfr_v1_") + 48

        # Verify repository was called
        mock_repo.add_one.assert_called_once()
        added_entity = mock_repo.add_one.call_args[0][0]
        assert isinstance(added_entity, OAuthRefreshTokenEntity)

    def test_generate_tokens_access_token_claims(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        ura_number = UraNumber("87654321")
        target_aud = "https://api.example.com"
        scopes = "prs:read"
        fingerprint = "fp-value"
        access_token, _ = oauth_service.generate_tokens(
            ura_number=ura_number,
            target_aud=target_aud,
            scopes=scopes,
            fingerprint=fingerprint,
        )

        # Decode without verification to check claims
        decoded = jwt.decode(access_token, options={"verify_signature": False})

        assert decoded["iss"] == oauth_service.config.base_url
        assert decoded["aud"] == target_aud
        assert decoded["sub"] == str(ura_number)
        assert decoded["scope"] == scopes
        assert decoded["cnf"]["x5t#S256"] == fingerprint
        assert "iat" in decoded
        assert "nbf" in decoded
        assert "exp" in decoded
        assert "jti" in decoded

    def test_generate_tokens_access_token_expiry(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        now = int(time.time())

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        decoded = jwt.decode(access_token, options={"verify_signature": False})

        # Check expiry is approximately correct (within 5 seconds)
        expected_exp = now + oauth_service.config.access_token_lifetime_seconds
        assert abs(decoded["exp"] - expected_exp) < 5

        # Check iat and nbf are approximately now
        assert abs(decoded["iat"] - now) < 5
        assert abs(decoded["nbf"] - now) < 5

    def test_generate_tokens_access_token_header(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo
        oauth_service.jwks_service.get_active_kid.return_value = "test-kid-123"

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        # Get unverified header
        header = jwt.get_unverified_header(access_token)

        assert header["kid"] == "test-kid-123"
        assert header["typ"] == "JWT"
        assert header["alg"] == "RS256"

    def test_generate_tokens_uses_key_returned_for_active_kid(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo
        key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

        oauth_service.jwks_service.get_active_kid.return_value = "key2"
        oauth_service.jwks_service.get_private_key.return_value = key2

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        header = jwt.get_unverified_header(access_token)
        assert header["kid"] == "key2"
        oauth_service.jwks_service.get_private_key.assert_called_once_with("key2")

        decoded = jwt.decode(
            access_token,
            key2.public_key(),
            algorithms=["RS256"],
            audience="https://api.example.com",
            issuer=oauth_service.config.base_url,
        )
        assert decoded["sub"] == "12345678"

    def test_generate_tokens_raises_when_no_key_for_active_kid(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo
        oauth_service.jwks_service.get_active_kid.return_value = "missing-kid"
        oauth_service.jwks_service.get_private_key.side_effect = KeyError("missing-kid")

        with pytest.raises(KeyError, match="missing-kid"):
            oauth_service.generate_tokens(
                ura_number=UraNumber("12345678"),
                target_aud="https://api.example.com",
                scopes="epd:read",
                fingerprint="fp",
            )

        mock_repo.add_one.assert_not_called()

    def test_generate_tokens_fails_signature_verification_with_wrong_key(
        self,
        oauth_service,
        mock_session_and_repo,
    ):
        mock_session, mock_repo = mock_session_and_repo
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        with pytest.raises(jwt.InvalidSignatureError):
            jwt.decode(
                access_token,
                wrong_key.public_key(),
                algorithms=["RS256"],
                audience="https://api.example.com",
                issuer=oauth_service.config.base_url,
            )

    def test_generate_tokens_refresh_token_entity(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        ura_number = UraNumber("99887766")
        target_aud = "https://api.example.com"
        scopes = "epd:read epd:write"
        fingerprint = "test-fp"

        now = datetime.now(timezone.utc).timestamp()

        _, refresh_token = oauth_service.generate_tokens(
            ura_number=ura_number,
            target_aud=target_aud,
            scopes=scopes,
            fingerprint=fingerprint,
        )

        # Get the entity that was added
        added_entity = mock_repo.add_one.call_args[0][0]

        assert added_entity.ura_number == str(ura_number)
        assert added_entity.audience == target_aud
        assert added_entity.scopes == scopes
        assert added_entity.mtls_x5t_s256 == fingerprint

        # Check token hash
        expected_hash = hashlib.sha256(refresh_token.encode("ascii")).hexdigest()
        assert added_entity.token_sha256 == expected_hash

        # Check expiry
        expected_exp = datetime.fromtimestamp(
            now + oauth_service.config.refresh_token_lifetime_seconds, tz=timezone.utc
        )
        # Allow 5 second difference
        assert abs((added_entity.expires_at - expected_exp).total_seconds()) < 5

    def test_generate_tokens_stores_oin(self, oauth_service, mock_session_and_repo):
        _, mock_repo = mock_session_and_repo
        oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
            extra_claims=ExtraClaims(
                oin=Oin("00000001000000000001"),
                source_id="src-id",
                authorized_role="test-role",
            ),
        )
        added_entity = mock_repo.add_one.call_args[0][0]
        assert added_entity.extra_claims["oin"] == "00000001000000000001"

    def test_generate_tokens_stores_source_id(self, oauth_service, mock_session_and_repo):
        _, mock_repo = mock_session_and_repo
        oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
            extra_claims=ExtraClaims(
                oin=Oin("00000001000000000001"),
                source_id="src-42",
                authorized_role="test-role",
            ),
        )
        added_entity = mock_repo.add_one.call_args[0][0]
        assert added_entity.extra_claims["source_id"] == "src-42"

    def test_generate_tokens_oin_defaults_to_none(self, oauth_service, mock_session_and_repo):
        _, mock_repo = mock_session_and_repo
        oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )
        added_entity = mock_repo.add_one.call_args[0][0]
        assert added_entity.extra_claims == {}

    def test_generate_tokens_unique_jti(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        access_token1, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        access_token2, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        decoded1 = jwt.decode(access_token1, options={"verify_signature": False})
        decoded2 = jwt.decode(access_token2, options={"verify_signature": False})

        assert decoded1["jti"] != decoded2["jti"]

    def test_generate_tokens_unique_refresh_tokens(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        _, refresh_token1 = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        _, refresh_token2 = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        assert refresh_token1 != refresh_token2

    def test_generate_tokens_can_verify_signature(self, oauth_service, mock_session_and_repo, private_key):
        mock_session, mock_repo = mock_session_and_repo

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        # Should be able to decode with public key
        public_key = private_key.public_key()
        decoded = jwt.decode(
            access_token,
            public_key,
            algorithms=["RS256"],
            audience="https://api.example.com",
            issuer=oauth_service.config.base_url,
        )

        assert decoded["sub"] == "12345678"


class TestGetWellKnownMetadata:
    def test_get_well_known_metadata_structure(self, oauth_service):
        metadata = oauth_service.get_well_known_metadata()

        assert isinstance(metadata, dict)
        assert "issuer" in metadata
        assert "token_endpoint" in metadata
        assert "jwks_uri" in metadata
        assert "grant_types_supported" in metadata
        assert "token_endpoint_auth_methods_supported" in metadata
        assert "token_endpoint_auth_signing_alg_values_supported" in metadata
        assert "tls_client_certificate_bound_access_tokens" in metadata

    def test_get_well_known_metadata_values(self, oauth_service, mock_config):
        metadata = oauth_service.get_well_known_metadata()

        assert metadata["issuer"] == mock_config.base_url
        assert metadata["token_endpoint"] == f"{mock_config.base_url}/oauth/token"
        assert metadata["jwks_uri"] == f"{mock_config.base_url}/oauth/jwks.json"
        assert "client_credentials" in metadata["grant_types_supported"]
        assert "refresh_token" in metadata["grant_types_supported"]
        assert "tls_client_auth" in metadata["token_endpoint_auth_methods_supported"]
        assert "private_key_jwt" in metadata["token_endpoint_auth_methods_supported"]
        assert "RS256" in metadata["token_endpoint_auth_signing_alg_values_supported"]
        assert metadata["tls_client_certificate_bound_access_tokens"] is True

    def test_get_well_known_metadata_empty_base_url(self, mock_database, mock_config):
        mock_config.base_url = ""
        service = OAuthService(mock_database, mock_config, Mock())

        metadata = service.get_well_known_metadata()
        assert metadata["issuer"] == ""
        assert metadata["token_endpoint"] == "/oauth/token"

    def test_get_well_known_metadata_none_base_url(self, mock_database, mock_config):
        mock_config.base_url = None
        service = OAuthService(mock_database, mock_config, Mock())

        metadata = service.get_well_known_metadata()
        assert metadata["issuer"] == ""


class TestDeleteRefreshToken:
    def test_delete_refresh_token_success(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        entity = OAuthRefreshTokenEntity(
            ura_number="12345678",
            token_sha256="hash123",
            audience="https://api.example.com",
            scopes="epd:read",
            expires_at=datetime.now(),
            mtls_x5t_s256="fp",
        )

        oauth_service._delete_refresh_token(entity)
        mock_repo.delete_one.assert_called_once_with(entity)

    def test_delete_refresh_token_uses_session(self, oauth_service, mock_database):
        entity = OAuthRefreshTokenEntity(
            ura_number="12345678",
            token_sha256="hash123",
            audience="https://api.example.com",
            scopes="epd:read",
            expires_at=datetime.now(),
            mtls_x5t_s256="fp",
        )

        oauth_service._delete_refresh_token(entity)
        mock_database.get_db_session.assert_called_once()


class TestValidateRefreshToken:
    def test_validate_refresh_token_success(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo

        expected_entity = OAuthRefreshTokenEntity(
            ura_number="12345678",
            token_sha256="hash123",
            audience="https://api.example.com",
            scopes="epd:read",
            expires_at=datetime.now(),
            mtls_x5t_s256="fp",
        )
        mock_repo.get_valid_token_by_sha256.return_value = expected_entity

        token_hash = "hash123"
        result = oauth_service.validate_refresh_token(token_hash)
        assert result == expected_entity
        mock_repo.get_valid_token_by_sha256.assert_called_once_with(token_hash)

    def test_validate_refresh_token_not_found(self, oauth_service, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo
        mock_repo.get_valid_token_by_sha256.return_value = None

        with pytest.raises(OAuthInvalidClientError) as exc_info:
            oauth_service.validate_refresh_token("nonexistent-hash")

        assert "Invalid or expired refresh token" in str(exc_info.value)

    def test_validate_refresh_token_uses_session(self, oauth_service, mock_database, mock_session_and_repo):
        mock_session, mock_repo = mock_session_and_repo
        mock_repo.get_valid_token_by_sha256.return_value = None

        try:
            oauth_service.validate_refresh_token("hash")
        except OAuthInvalidClientError:
            pass

        mock_database.get_db_session.assert_called_once()


class TestRotateRefreshToken:
    def test_rotate_tokens_maps_fields_and_deletes(self, oauth_service):
        refresh_entry = OAuthRefreshTokenEntity(
            ura_number="12345678",
            token_sha256="hash",
            audience="https://api.example.com",
            scopes="epd:read",
            expires_at=datetime.now(timezone.utc),
            mtls_x5t_s256="fp",
            extra_claims={"oin": "00000001000000000001", "source_id": "src-1"},
        )

        oauth_service.generate_tokens = Mock(return_value=("access", "refresh"))
        oauth_service._delete_refresh_token = Mock()

        result = oauth_service.rotate_tokens(refresh_entry)

        assert result == ("access", "refresh")
        oauth_service.generate_tokens.assert_called_once()
        args, kwargs = oauth_service.generate_tokens.call_args
        assert args[0] == UraNumber("12345678")
        assert args[1] == "https://api.example.com"
        assert args[2] == "epd:read"
        assert args[3] == "fp"
        assert kwargs["extra_claims"] == ExtraClaims(oin=Oin("00000001000000000001"), source_id="src-1")
        oauth_service._delete_refresh_token.assert_called_once_with(refresh_entry)

    def test_rotate_tokens_continues_when_delete_fails(self, oauth_service):
        # TODO: We should not allow this to fail as the refresh token stays valid, but test it for now.
        refresh_entry = OAuthRefreshTokenEntity(
            ura_number="12345678",
            token_sha256="hash",
            audience="https://api.example.com",
            scopes="epd:read",
            expires_at=datetime.now(timezone.utc),
            mtls_x5t_s256="fp",
            extra_claims={},
        )

        oauth_service.generate_tokens = Mock(return_value=("access", "refresh"))
        oauth_service._delete_refresh_token = Mock(side_effect=RuntimeError("db down"))

        result = oauth_service.rotate_tokens(refresh_entry)

        assert result == ("access", "refresh")
        oauth_service.generate_tokens.assert_called_once()
        oauth_service._delete_refresh_token.assert_called_once_with(refresh_entry)


class TestGenerateString:
    def test_generate_string_correct_length(self):
        result = generate_string(10)
        assert len(result) == 10

    def test_generate_string_zero_length(self):
        result = generate_string(0)
        assert result == ""

    def test_generate_string_large_length(self):
        result = generate_string(1000)
        assert len(result) == 1000

    def test_generate_string_negative_length(self):
        with pytest.raises(ValueError) as exc_info:
            generate_string(-1)

        assert "length must be >= 0" in str(exc_info.value)

    def test_generate_string_charset(self):
        valid_chars = set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        result = generate_string(100)

        for char in result:
            assert char in valid_chars

    def test_generate_string_unique(self):
        results = [generate_string(48) for _ in range(100)]
        assert len(results) == len(set(results))


class TestOAuthExceptions:
    def test_oauth_error_attributes(self):
        error = OAuthError("invalid_request", "The request is invalid", 400)
        assert error.code == "invalid_request"
        assert error.description == "The request is invalid"
        assert error.status_code == 400
        assert str(error) == "The request is invalid"

    def test_oauth_error_default_status_code(self):
        error = OAuthError("invalid_request", "The request is invalid")
        assert error.status_code == 400

    def test_oauth_error_custom_status_code(self):
        error = OAuthError("server_error", "Internal error", 500)
        assert error.status_code == 500

    def test_oauth_error_inheritance(self):
        assert issubclass(OAuthError, Exception)

    def test_oauth_invalid_client_error(self):
        error = OAuthInvalidClientError("Client authentication failed")
        assert str(error) == "Client authentication failed"
        assert isinstance(error, Exception)

    def test_oauth_invalid_request_error(self):
        error = OAuthInvalidRequestError("Invalid request format")
        assert str(error) == "Invalid request format"
        assert isinstance(error, Exception)

    def test_exceptions_can_be_caught(self):
        try:
            raise OAuthError("test", "Test error")
        except OAuthError as e:
            assert e.code == "test"

        try:
            raise OAuthInvalidClientError("Test")
        except OAuthInvalidClientError as e:
            assert str(e) == "Test"

        try:
            raise OAuthInvalidRequestError("Test")
        except OAuthInvalidRequestError as e:
            assert str(e) == "Test"


class TestIntegration:
    def test_full_token_lifecycle(self, oauth_service, mock_session_and_repo, private_key):
        mock_session, mock_repo = mock_session_and_repo

        # Generate tokens
        access_token, refresh_token = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read epd:write",
            fingerprint="test-fp",
        )

        # Verify access token can be decoded
        public_key = private_key.public_key()
        decoded = jwt.decode(
            access_token,
            public_key,
            algorithms=["RS256"],
            audience="https://api.example.com",
            issuer=oauth_service.config.base_url,
        )

        assert decoded["sub"] == "12345678"
        assert decoded["scope"] == "epd:read epd:write"

        # Verify refresh token entity was stored
        assert mock_repo.add_one.called
        entity = mock_repo.add_one.call_args[0][0]

        # Hash matches
        expected_hash = hashlib.sha256(refresh_token.encode("ascii")).hexdigest()
        assert entity.token_sha256 == expected_hash

        # Can validate the refresh token
        mock_repo.get_valid_token_by_sha256.return_value = entity
        validated = oauth_service.validate_refresh_token(expected_hash)
        assert validated == entity

    def test_metadata_matches_token_issuer(self, oauth_service, mock_session_and_repo, private_key):
        mock_session, mock_repo = mock_session_and_repo

        metadata = oauth_service.get_well_known_metadata()

        access_token, _ = oauth_service.generate_tokens(
            ura_number=UraNumber("12345678"),
            target_aud="https://api.example.com",
            scopes="epd:read",
            fingerprint="fp",
        )

        decoded = jwt.decode(access_token, options={"verify_signature": False})
        assert metadata["issuer"] == decoded["iss"]
