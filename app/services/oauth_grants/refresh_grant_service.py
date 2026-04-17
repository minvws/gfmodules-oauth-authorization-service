import hashlib
import hmac
import logging

from fastapi import Request

from app.models.token_grants import ExtraClaims, TokenResult
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import ClientCertificateService
from app.services.jwks import JwksService
from app.services.oauth import OAuthService
from app.services.oauth_grants.utils import log_token_issued

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class RefreshTokenGrantService:
    def __init__(
        self,
        oauth_service: OAuthService,
        jwks_service: JwksService,
        client_certificate_service: ClientCertificateService,
    ) -> None:
        self.oauth_service = oauth_service
        self.jwks_service = jwks_service
        self.client_certificate_service = client_certificate_service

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

        cert_info = self.client_certificate_service.resolve(request)

        if not refresh_token_entry.mtls_x5t_s256:
            logger.error("missing stored mTLS certificate fingerprint on refresh token.")
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        stored_fingerprint = refresh_token_entry.mtls_x5t_s256
        if not hmac.compare_digest(stored_fingerprint, cert_info.fingerprint):
            logger.error("mTLS certificate fingerprint mismatch during refresh.")
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        logger.debug("refreshing access token with scopes: %r", refresh_token_entry.scopes)

        kid = self.jwks_service.get_active_kid()
        private_key = self.jwks_service.get_private_key(kid)
        (access_token, new_refresh_token) = self.oauth_service.generate_tokens(
            UraNumber(refresh_token_entry.ura_number),
            refresh_token_entry.audience,
            refresh_token_entry.scopes,
            stored_fingerprint,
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
