import logging
import time
import uuid
from typing import Any, Dict

import jwt

from app.config import ConfigOAuth
from app.models.oin import Oin
from app.models.token_grants import PrsExtraClaims
from app.services.jwks import JwksService
from app.services.oauth.service import OAuthService

logger = logging.getLogger(__name__)


class PrsOAuthService(OAuthService):
    def __init__(self, config: ConfigOAuth, jwks_service: JwksService) -> None:

        super().__init__(config)
        self.jwks_service = jwks_service

    def generate_token(
        self,
        target_aud: str,
        scopes: str,
        fingerprint: str,
        oin: Oin,
        extra_claims: PrsExtraClaims | None = None,
    ) -> str:
        """
        Generate an OAuth2 access token
        """
        now = int(time.time())
        kid = self.jwks_service.get_active_kid()
        private_key = self.jwks_service.get_private_key(kid)

        logger.debug(
            "issuing access token (kid=%s, ura=%s, aud=%r, scope=%r, lifetime=%ds)",
            kid,
            target_aud,
            scopes,
            self.config.access_token_lifetime_seconds,
        )

        payload: Dict[str, Any] = {
            "iss": self.config.base_url,
            "aud": target_aud,
            "sub": oin.value,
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
        return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)
