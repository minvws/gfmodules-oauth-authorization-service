import hashlib
import hmac
import logging

from fastapi import Request

from app.models.token_grants import TokenResult
from app.oauth_exceptions import OAuthInvalidClientError, OinValidationError
from app.services.client_certificate import ClientCertificateService
from app.services.oauth import OAuthService
from app.services.oauth_grants.utils import log_token_issued
from app.services.oin import OinService

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class RefreshTokenGrantService:
    def __init__(
        self,
        oauth_service: OAuthService,
        client_certificate_service: ClientCertificateService,
        oin_service: OinService,
    ) -> None:
        self.oauth_service = oauth_service
        self.client_certificate_service = client_certificate_service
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

        cert_info = self.client_certificate_service.resolve(request)

        if not refresh_token_entry.mtls_x5t_s256:
            logger.error("missing stored mTLS certificate fingerprint on refresh token.")
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        stored_fingerprint = refresh_token_entry.mtls_x5t_s256
        if not hmac.compare_digest(stored_fingerprint, cert_info.fingerprint):
            logger.error("mTLS certificate fingerprint mismatch during refresh.")
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        if cert_info.cert_type == "oin":
            try:
                self.oin_service.validate_refresh_oin(cert_info, refresh_token_entry)
            except OinValidationError as e:
                logger.error("OIN validation failed during refresh: %s", e)
                raise OAuthInvalidClientError(str(e))

        logger.debug("refreshing access token with scopes: %r", refresh_token_entry.scopes)

        access_token, refresh_token = self.oauth_service.rotate_tokens(refresh_token_entry)

        log_token_issued(logger, request, self.oauth_service, refresh_token_entry.ura_number)

        return TokenResult(
            access_token=access_token,
            refresh_token=refresh_token,
            scope=refresh_token_entry.scopes,
            ura_number=refresh_token_entry.ura_number,
        )
