# import time
# from unittest.mock import Mock
#
# import jwt
# import pytest
# from cryptography.hazmat.backends import default_backend
# from cryptography.hazmat.primitives.asymmetric import rsa
#
# from app.config import ConfigOAuth
# from app.models.oin import Oin
# from app.models.token_grants import NviExtraClaims
# from app.models.ura import UraNumber
# from app.oauth_exceptions import (
#     OAuthError,
#     OAuthInvalidClientError,
#     OAuthInvalidRequestError,
# )
# from app.services.jwks import JwksService
# # from app.services.oauth import OAuthService
#
#
# @pytest.fixture
# def private_key():
#     return rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
#
#
# @pytest.fixture
# def mock_config():
#     config = Mock(spec=ConfigOAuth)
#     config.base_url = "auth.example.com"
#     config.access_token_lifetime_seconds = 3600
#     return config
#
#
# @pytest.fixture
# def mock_jwks_service(private_key):
#     jwks_service = Mock(spec=JwksService)
#     jwks_service.get_active_kid.return_value = "key1"
#     jwks_service.get_private_key.return_value = private_key
#     return jwks_service
#
#
# @pytest.fixture
# def oauth_service(mock_config, mock_jwks_service):
#     return OAuthService(mock_config, mock_jwks_service)
#
#
# class TestOAuthServiceInit:
#     def test_init_stores_config(self, mock_config, mock_jwks_service):
#         service = OAuthService(mock_config, mock_jwks_service)
#         assert service.config == mock_config
#
#     def test_init_stores_jwks_service(self, mock_config, mock_jwks_service):
#         service = OAuthService(mock_config, mock_jwks_service)
#         assert service.jwks_service is mock_jwks_service
#
#
# class TestGenerateTokens:
#     def test_generate_tokens_success(self, oauth_service):
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read epd:write",
#             fingerprint="test-fingerprint-123",
#         )
#
#         assert isinstance(access_token, str)
#         assert len(access_token) > 0
#
#     def test_generate_tokens_access_token_claims(self, oauth_service):
#         ura_number = UraNumber("87654321")
#         target_aud = "https://api.example.com"
#         scopes = "prs:read"
#         fingerprint = "fp-value"
#         access_token = oauth_service.generate_tokens(
#             ura_number=ura_number,
#             target_aud=target_aud,
#             scopes=scopes,
#             fingerprint=fingerprint,
#         )
#
#         decoded = jwt.decode(access_token, options={"verify_signature": False})
#
#         assert decoded["iss"] == oauth_service.config.base_url
#         assert decoded["aud"] == target_aud
#         assert decoded["sub"] == str(ura_number)
#         assert decoded["scope"] == scopes
#         assert decoded["cnf"]["x5t#S256"] == fingerprint
#         assert "iat" in decoded
#         assert "nbf" in decoded
#         assert "exp" in decoded
#         assert "jti" in decoded
#
#     def test_generate_tokens_access_token_expiry(self, oauth_service):
#         now = int(time.time())
#
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         decoded = jwt.decode(access_token, options={"verify_signature": False})
#
#         expected_exp = now + oauth_service.config.access_token_lifetime_seconds
#         assert abs(decoded["exp"] - expected_exp) < 5
#         assert abs(decoded["iat"] - now) < 5
#         assert abs(decoded["nbf"] - now) < 5
#
#     def test_generate_tokens_access_token_header(self, oauth_service):
#         oauth_service.jwks_service.get_active_kid.return_value = "test-kid-123"
#
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         header = jwt.get_unverified_header(access_token)
#
#         assert header["kid"] == "test-kid-123"
#         assert header["typ"] == "JWT"
#         assert header["alg"] == "RS256"
#
#     def test_generate_tokens_uses_key_returned_for_active_kid(self, oauth_service):
#         key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
#
#         oauth_service.jwks_service.get_active_kid.return_value = "key2"
#         oauth_service.jwks_service.get_private_key.return_value = key2
#
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         header = jwt.get_unverified_header(access_token)
#         assert header["kid"] == "key2"
#         oauth_service.jwks_service.get_private_key.assert_called_once_with("key2")
#
#         decoded = jwt.decode(
#             access_token,
#             key2.public_key(),
#             algorithms=["RS256"],
#             audience="https://api.example.com",
#             issuer=oauth_service.config.base_url,
#         )
#         assert decoded["sub"] == "12345678"
#
#     def test_generate_tokens_raises_when_no_key_for_active_kid(self, oauth_service):
#         oauth_service.jwks_service.get_active_kid.return_value = "missing-kid"
#         oauth_service.jwks_service.get_private_key.side_effect = KeyError("missing-kid")
#
#         with pytest.raises(KeyError, match="missing-kid"):
#             oauth_service.generate_tokens(
#                 ura_number=UraNumber("12345678"),
#                 target_aud="https://api.example.com",
#                 scopes="epd:read",
#                 fingerprint="fp",
#             )
#
#     def test_generate_tokens_fails_signature_verification_with_wrong_key(self, oauth_service):
#         wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
#
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         with pytest.raises(jwt.InvalidSignatureError):
#             jwt.decode(
#                 access_token,
#                 wrong_key.public_key(),
#                 algorithms=["RS256"],
#                 audience="https://api.example.com",
#                 issuer=oauth_service.config.base_url,
#             )
#
#     def test_generate_tokens_unique_jti(self, oauth_service):
#         access_token1 = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         access_token2 = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         decoded1 = jwt.decode(access_token1, options={"verify_signature": False})
#         decoded2 = jwt.decode(access_token2, options={"verify_signature": False})
#
#         assert decoded1["jti"] != decoded2["jti"]
#
#     def test_generate_tokens_can_verify_signature(self, oauth_service, private_key):
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         public_key = private_key.public_key()
#         decoded = jwt.decode(
#             access_token,
#             public_key,
#             algorithms=["RS256"],
#             audience="https://api.example.com",
#             issuer=oauth_service.config.base_url,
#         )
#
#         assert decoded["sub"] == "12345678"
#
#     def test_generate_tokens_includes_extra_claims(self, oauth_service):
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#             extra_claims=NviExtraClaims(
#                 oin=Oin("00000001000000000001"),
#                 source_id="src-42",
#                 authorized_role="test-role",
#             ),
#         )
#         decoded = jwt.decode(access_token, options={"verify_signature": False})
#         assert decoded["oin"] == "00000001000000000001"
#         assert decoded["source_id"] == "src-42"
#
#
# class TestGetWellKnownMetadata:
#     def test_get_well_known_metadata_structure(self, oauth_service):
#         metadata = oauth_service.get_well_known_metadata()
#
#         assert isinstance(metadata, dict)
#         assert "issuer" in metadata
#         assert "token_endpoint" in metadata
#         assert "jwks_uri" in metadata
#         assert "grant_types_supported" in metadata
#         assert "token_endpoint_auth_methods_supported" in metadata
#         assert "token_endpoint_auth_signing_alg_values_supported" in metadata
#         assert "tls_client_certificate_bound_access_tokens" in metadata
#
#     def test_get_well_known_metadata_values(self, oauth_service, mock_config):
#         metadata = oauth_service.get_well_known_metadata()
#
#         assert metadata["issuer"] == mock_config.base_url
#         assert metadata["token_endpoint"] == f"{mock_config.base_url}/token"
#         assert metadata["jwks_uri"] == f"{mock_config.base_url}/jwks.json"
#         assert "client_credentials" in metadata["grant_types_supported"]
#         assert "tls_client_auth" in metadata["token_endpoint_auth_methods_supported"]
#         assert "private_key_jwt" in metadata["token_endpoint_auth_methods_supported"]
#         assert "RS256" in metadata["token_endpoint_auth_signing_alg_values_supported"]
#         assert metadata["tls_client_certificate_bound_access_tokens"] is True
#
#     def test_get_well_known_metadata_empty_base_url(self, mock_config):
#         mock_config.base_url = ""
#         service = OAuthService(mock_config, Mock())
#
#         metadata = service.get_well_known_metadata()
#         assert metadata["issuer"] == ""
#         assert metadata["token_endpoint"] == "/token"
#
#     def test_get_well_known_metadata_none_base_url(self, mock_config):
#         mock_config.base_url = None
#         service = OAuthService(mock_config, Mock())
#
#         metadata = service.get_well_known_metadata()
#         assert metadata["issuer"] == ""
#
#
# class TestOAuthExceptions:
#     def test_oauth_error_attributes(self):
#         error = OAuthError("invalid_request", "The request is invalid", 400)
#         assert error.code == "invalid_request"
#         assert error.description == "The request is invalid"
#         assert error.status_code == 400
#         assert str(error) == "The request is invalid"
#
#     def test_oauth_error_default_status_code(self):
#         error = OAuthError("invalid_request", "The request is invalid")
#         assert error.status_code == 400
#
#     def test_oauth_error_custom_status_code(self):
#         error = OAuthError("server_error", "Internal error", 500)
#         assert error.status_code == 500
#
#     def test_oauth_error_inheritance(self):
#         assert issubclass(OAuthError, Exception)
#
#     def test_oauth_invalid_client_error(self):
#         error = OAuthInvalidClientError("Client authentication failed")
#         assert str(error) == "Client authentication failed"
#         assert isinstance(error, Exception)
#
#     def test_oauth_invalid_request_error(self):
#         error = OAuthInvalidRequestError("Invalid request format")
#         assert str(error) == "Invalid request format"
#         assert isinstance(error, Exception)
#
#     def test_exceptions_can_be_caught(self):
#         try:
#             raise OAuthError("test", "Test error")
#         except OAuthError as e:
#             assert e.code == "test"
#
#         try:
#             raise OAuthInvalidClientError("Test")
#         except OAuthInvalidClientError as e:
#             assert str(e) == "Test"
#
#         try:
#             raise OAuthInvalidRequestError("Test")
#         except OAuthInvalidRequestError as e:
#             assert str(e) == "Test"
#
#
# class TestIntegration:
#     def test_full_token_lifecycle(self, oauth_service, private_key):
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read epd:write",
#             fingerprint="test-fp",
#         )
#
#         public_key = private_key.public_key()
#         decoded = jwt.decode(
#             access_token,
#             public_key,
#             algorithms=["RS256"],
#             audience="https://api.example.com",
#             issuer=oauth_service.config.base_url,
#         )
#
#         assert decoded["sub"] == "12345678"
#         assert decoded["scope"] == "epd:read epd:write"
#
#     def test_metadata_matches_token_issuer(self, oauth_service, private_key):
#         metadata = oauth_service.get_well_known_metadata()
#
#         access_token = oauth_service.generate_tokens(
#             ura_number=UraNumber("12345678"),
#             target_aud="https://api.example.com",
#             scopes="epd:read",
#             fingerprint="fp",
#         )
#
#         decoded = jwt.decode(access_token, options={"verify_signature": False})
#         assert metadata["issuer"] == decoded["iss"]
