import hashlib
import logging
import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Tuple

import jwt

from app.config import ConfigOAuth
from app.db.db import Database
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.db.repository.oauth_refresh_repository import OAuthRefreshRepository
from app.models.token_grants import ExtraClaims
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.jwks import JwksService

logger = logging.getLogger(__name__)


class OAuthService:
    def __init__(self, database: Database, config: ConfigOAuth, jwks_service: JwksService) -> None:
        self.config = config
        self.database = database
        self.jwks_service = jwks_service

    def generate_tokens(
        self,
        ura_number: UraNumber,
        target_aud: str,
        scopes: str,
        fingerprint: str,
        extra_claims: ExtraClaims | None = None,
    ) -> Tuple[str, str]:
        """
        Generate an OAuth2 access and refresh token
        """
        now = int(time.time())
        kid = self.jwks_service.get_active_kid()
        private_key = self.jwks_service.get_private_key(kid)

        logger.debug(
            "issuing access+refresh token (kid=%s, ura=%s, aud=%r, scope=%r, lifetime=%ds)",
            kid,
            ura_number,
            target_aud,
            scopes,
            self.config.access_token_lifetime_seconds,
        )

        payload: Dict[str, Any] = {
            "iss": self.config.base_url,
            "aud": target_aud,
            "sub": str(ura_number),
            "scope": scopes,
            "cnf": {"x5t#S256": fingerprint},
            "iat": now,
            "nbf": now,
            "exp": now + self.config.access_token_lifetime_seconds,
            "jti": str(uuid.uuid4()),
        }

        if extra_claims:
            payload.update(extra_claims.model_dump())

        headers = {"kid": kid, "typ": "JWT"}
        access_token = jwt.encode(payload, private_key, algorithm="RS256", headers=headers)

        refresh_token = "gfr_v1_" + generate_string(48)
        refresh_entity = OAuthRefreshTokenEntity(
            ura_number=str(ura_number),
            token_sha256=hashlib.sha256(refresh_token.encode("ascii")).hexdigest(),
            audience=target_aud,
            scopes=scopes,
            expires_at=datetime.fromtimestamp(now + self.config.refresh_token_lifetime_seconds, tz=timezone.utc),
            mtls_x5t_s256=fingerprint,
            extra_claims=extra_claims.model_dump() if extra_claims else {},
        )

        with self.database.get_db_session() as session:
            repo = session.get_repository(OAuthRefreshRepository)
            repo.add_one(refresh_entity)

        return access_token, refresh_token

    def rotate_tokens(self, refresh_token_entry: OAuthRefreshTokenEntity) -> Tuple[str, str]:
        """
        Delete refresh token and generate new OAuth2 access and refresh token
        """
        logger.debug(
            "rotating refresh token (ura=%s, aud=%r, scope=%r)",
            refresh_token_entry.ura_number,
            refresh_token_entry.audience,
            refresh_token_entry.scopes,
        )

        self._delete_refresh_token(refresh_token_entry)

        access_token, refresh_token = self.generate_tokens(
            UraNumber(refresh_token_entry.ura_number),
            refresh_token_entry.audience,
            refresh_token_entry.scopes,
            refresh_token_entry.mtls_x5t_s256,
            extra_claims=ExtraClaims(**refresh_token_entry.extra_claims),
        )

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

    def _delete_refresh_token(self, entity: OAuthRefreshTokenEntity) -> None:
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
                logger.debug("invalid or expired refresh token")
                raise OAuthInvalidClientError("Invalid or expired refresh token")

            # Expiry and revocation already checked during retrieval
            session.expunge(refresh_token)
            return refresh_token


def generate_string(length: int) -> str:
    """
    Generate random string [0-9a-zA-Z] of given length.
    """
    CHARSET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if length < 0:
        raise ValueError("length must be >= 0")

    return "".join(secrets.choice(CHARSET) for _ in range(length))
