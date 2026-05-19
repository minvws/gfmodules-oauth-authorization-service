import hashlib
import hmac
import logging

from fastapi import Request

from app.logging.events import Log
from app.logging.utils import log_token_issued
from app.models.token_grants import TokenResult
from app.oauth_exceptions import OAuthInvalidClientError, OinValidationError
from app.services.client_certificate import ClientCertificateService
from app.services.management_api import ManagementApiService
from app.services.oauth import OAuthService

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class RefreshTokenGrantService:
    def __init__(
        self,
        oauth_service: OAuthService,
        client_certificate_service: ClientCertificateService,
        management_api_service: ManagementApiService,
    ) -> None:
        self.oauth_service = oauth_service
        self.client_certificate_service = client_certificate_service
        self.management_api_service = management_api_service

    def process(self, request: Request, token: str) -> TokenResult:
        """
        Process a refresh_token grant. Raises OAuthInvalidClientError on auth failure.
        """
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        try:
            refresh_token_entry = self.oauth_service.validate_refresh_token(token_hash)
        except OAuthInvalidClientError:
            Log.event(
                logger,
                Log.EXPIRED_REFRESH_TOKEN,
                "invalid or expired refresh token",
                token_present=True,
            )
            raise OAuthInvalidClientError("The refresh token is invalid or expired.")

        cert_info = self.client_certificate_service.resolve(request)

        if not refresh_token_entry.mtls_x5t_s256:
            Log.event(
                logger,
                Log.FINGERPRINT_MISMATCH,
                "missing stored mTLS certificate fingerprint on refresh token",
                cert_thumbprint=Log.hash_thumbprint(cert_info.fingerprint),
            )
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        stored_fingerprint = refresh_token_entry.mtls_x5t_s256
        if not hmac.compare_digest(stored_fingerprint, cert_info.fingerprint):
            Log.event(
                logger,
                Log.FINGERPRINT_MISMATCH,
                "mTLS certificate fingerprint mismatch during refresh",
                cert_thumbprint_jwt=Log.hash_thumbprint(stored_fingerprint),
                cert_thumbprint_presented=Log.hash_thumbprint(cert_info.fingerprint),
            )
            raise OAuthInvalidClientError("mTLS certificate fingerprint mismatch.")

        if cert_info.cert_type == "oin":
            try:
                self.management_api_service.validate_refresh_oin(cert_info, refresh_token_entry)
            except OinValidationError as e:
                Log.event(
                    logger,
                    Log.OIN_VALIDATION_FAILED,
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
            client_id=Log.hash_thumbprint(cert_info.fingerprint),
        )

        return TokenResult(
            access_token=access_token,
            refresh_token=refresh_token,
            scope=refresh_token_entry.scopes,
            ura_number=refresh_token_entry.ura_number,
        )
