import hashlib
import logging
from typing import Annotated

from fastapi import Depends, Request

from app.dependencies import (
    get_jwks_service,
    get_oauth_service,
    get_oin_service,
)
from app.models.token_grants import ExtraClaims, TokenResult
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError, OinValidationError
from app.services.jwks import JwksService
from app.services.oauth import OAuthService
from app.services.oauth_grants.utils import log_token_issued
from app.services.oin import OinService

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class RefreshTokenGrantService:
    def __init__(
        self,
        oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
        jwks_service: Annotated[JwksService, Depends(get_jwks_service)],
        oin_service: Annotated[OinService, Depends(get_oin_service)],
    ) -> None:
        self.oauth_service = oauth_service
        self.jwks_service = jwks_service
        self.oin_service = oin_service

    def process(self, request: Request, token: str) -> TokenResult:
        """
        Process a refresh_token grant. Raises OAuthInvalidClientError on auth failure.
        """
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        try:
            refresh_token_entry = self.oauth_service.validate_refresh_token(token_hash)
        except OAuthInvalidClientError:
            logger.error("invalid or expired refresh token.")
            raise OAuthInvalidClientError("The refresh token is invalid or expired.")

        try:
            self.oin_service.validate_refresh_oin(request, refresh_token_entry)
        except OinValidationError as e:
            logger.error("OIN validation failed during refresh: %s", e)
            raise OAuthInvalidClientError(str(e))

        logger.debug("refreshing access token with scopes: %r", refresh_token_entry.scopes)

        kid = self.jwks_service.get_active_kid()
        private_key = self.jwks_service.get_private_key(kid)
        (access_token, new_refresh_token) = self.oauth_service.generate_tokens(
            UraNumber(refresh_token_entry.ura_number),
            refresh_token_entry.audience,
            refresh_token_entry.scopes,
            refresh_token_entry.mtls_x5t_s256,
            kid,
            private_key,
            extra_claims=ExtraClaims(**refresh_token_entry.extra_claims),
        )

        # Delete old refresh token only after new tokens are successfully generated
        try:
            self.oauth_service.delete_refresh_token(refresh_token_entry)
        except Exception:
            logger.exception(
                "failed to delete old refresh token for URA number: %r. Token may still be valid.",
                refresh_token_entry.ura_number,
            )

        log_token_issued(logger, request, self.oauth_service, refresh_token_entry.ura_number)

        return TokenResult(
            access_token=access_token,
            refresh_token=new_refresh_token,
            scope=refresh_token_entry.scopes,
            ura_number=refresh_token_entry.ura_number,
        )
