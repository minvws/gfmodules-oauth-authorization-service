import hashlib
import logging
import secrets
import time
import uuid
from datetime import datetime
from typing import Any, Dict, Tuple

import jwt

from app.config import ConfigOAuth
from app.db.db import Database
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.db.repository.oauth_refresh_repository import OAuthRefreshRepository
from app.models.ura import UraNumber
from app.utils import scope_to_list

logger = logging.getLogger(__name__)


class OAuthError(Exception):
    """
    Raised for general OAuth2 errors.
    """

    def __init__(self, code: str, description: str, status_code: int = 400):
        super().__init__(description)
        self.code = code
        self.description = description
        self.status_code = status_code


class OAuthInvalidClientError(Exception):
    """
    Raised when the OAuth2 client authentication fails.
    """

    pass


class OAuthInvalidRequestError(Exception):
    """
    Raised when the OAuth2 request is invalid.
    """

    pass


class OAuthService:
    def __init__(self, database: Database, config: ConfigOAuth) -> None:
        self.config = config
        self.database = database

    def get_override_ura(self) -> str:
        """
        Get the override URA number when OAuth2 is disabled.
        """
        return self.config.override_authentication_ura or "00000000"

    def generate_tokens(
        self,
        ura_number: UraNumber,
        target_aud: str,
        scopes: str,
        fingerprint: str,
        kid: str,
        private_key: Any,
    ) -> Tuple[str, str]:
        """
        Generate an OAuth2 access and refresh token
        """
        now = int(time.time())
        payload: Dict[str, Any] = {
            "iss": self.config.base_url,
            "aud": target_aud,
            "sub": str(ura_number),
            "scope": scope_to_list(scopes),
            "cnf": {"x5t#S256": fingerprint},
            "iat": now,
            "nbf": now,
            "exp": now + self.config.access_token_lifetime_seconds,
            "jti": str(uuid.uuid4()),
        }

        headers = {"kid": kid, "typ": "JWT"}
        token = jwt.encode(payload, private_key, algorithm="RS256", headers=headers)
        token.decode("ascii") if isinstance(token, bytes) else token
        access_token = token

        refresh_token = "gfr_v1_" + generate_string(48)
        refresh_entity = OAuthRefreshTokenEntity(
            ura_number=str(ura_number),
            token_sha256=hashlib.sha256(refresh_token.encode("ascii")).hexdigest(),
            audience=target_aud,
            scopes=scopes,
            expires_at=datetime.fromtimestamp(now + self.config.refresh_token_lifetime_seconds),
            mtls_x5t_s256=fingerprint,
        )

        with self.database.get_db_session() as session:
            repo = session.get_repository(OAuthRefreshRepository)
            repo.add_one(refresh_entity)

        return access_token, refresh_token

    def get_well_known_metadata(self) -> Dict[str, Any]:
        base_url = self.config.base_url or ""

        return {
            "issuer": f"{base_url}",
            "token_endpoint": f"{base_url}/oauth/token",
            "jwks_uri": f"{base_url}/oauth/jwks.json",
            "grant_types_supported": ["client_credentials", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["tls_client_auth", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
            "tls_client_certificate_bound_access_tokens": True,
        }

    def delete_refresh_token(self, entity: OAuthRefreshTokenEntity) -> None:
        """
        Delete a refresh token by its ID.
        """
        with self.database.get_db_session() as session:
            repo = session.get_repository(OAuthRefreshRepository)
            repo.delete_one(entity)

    def validate_refresh_token(self, token_hash: str) -> OAuthRefreshTokenEntity:
        """
        Validate a refresh token by its SHA-256 hash. Will return the token entity if valid, otherwise raises an error.
        """
        with self.database.get_db_session() as session:
            repo = session.get_repository(OAuthRefreshRepository)
            refresh_token = repo.get_valid_token_by_sha256(token_hash)
            if not refresh_token:
                logger.debug("Invalid or expired refresh token")
                raise OAuthInvalidClientError("Invalid or expired refresh token")

            # Expiry and revokation already checked during retrieval
            return refresh_token


def generate_string(length: int) -> str:
    """
    Generate random string [0-9a-zA-Z-_] of given length.
    """
    CHARSET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if length < 0:
        raise ValueError("length must be >= 0")

    return "".join(secrets.choice(CHARSET) for _ in range(length))
