import hashlib
import hmac
import logging

from fastapi import Request

from app.logging.events import (
    EXPIRED_REFRESH_TOKEN,
    FINGERPRINT_MISMATCH,
    OIN_VALIDATION_FAILED,
    hash_thumbprint,
    log_event,
)
from app.logging.utils import log_token_issued
from app.models.token_grants import TokenResult
from app.oauth_exceptions import OAuthInvalidClientError, OinValidationError
from app.services.client_certificate import ClientCertificateService
from app.services.oauth import OAuthService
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
            log_event(
                logger,
                EXPIRED_REFRESH_TOKEN,
                "invalid or expired refresh token",
                token_present=True,
            )
            raise OAuthInvalidClientError("The refresh token is invalid or expired.")

        cert_info = self.client_certificate_service.resolve(request)

        if not refresh_token_entry.mtls_x5t_s256:
            log_event(
                logger,
                FINGERPRINT_MISMATCH,
                "missing stored mTLS certificate fingerprint on refresh token",
                cert_thumbprint=hash_thumbprint(cert_info.fingerprint),
            )
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        stored_fingerprint = refresh_token_entry.mtls_x5t_s256
        if not hmac.compare_digest(stored_fingerprint, cert_info.fingerprint):
            log_event(
                logger,
                FINGERPRINT_MISMATCH,
                "mTLS certificate fingerprint mismatch during refresh",
                cert_thumbprint_jwt=hash_thumbprint(stored_fingerprint),
                cert_thumbprint_presented=hash_thumbprint(cert_info.fingerprint),
            )
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        if cert_info.cert_type == "oin":
            try:
                self.oin_service.validate_refresh_oin(cert_info, refresh_token_entry)
            except OinValidationError as e:
                log_event(
                    logger,
                    OIN_VALIDATION_FAILED,
                    "OIN validation failed during refresh",
                )
                raise OAuthInvalidClientError(str(e))

        logger.debug("refreshing access token with scopes: %r", refresh_token_entry.scopes)

        access_token, refresh_token = self.oauth_service.rotate_tokens(refresh_token_entry)

        source_identifier = (refresh_token_entry.extra_claims or {}).get("source_id")
        log_token_issued(
            logger,
            request,
            self.oauth_service,
            ura_number=refresh_token_entry.ura_number,
            source_identifier=source_identifier,
            client_id=hash_thumbprint(cert_info.fingerprint),
        )

        return TokenResult(
            access_token=access_token,
            refresh_token=refresh_token,
            scope=refresh_token_entry.scopes,
            ura_number=refresh_token_entry.ura_number,
        )
