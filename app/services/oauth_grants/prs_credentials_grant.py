import logging
from typing import List

from fastapi import Request

from app.logging.events import Log
from app.logging.utils import (
    log_invalid_scope,
    log_missing_authorized_role,
    log_missing_scope,
    log_missing_target_audience,
    log_target_audience_not_recognized,
    log_token_issued,
)
from app.models.token_grants import (
    PrsCertCredentials,
    PrsExtraClaims,
    PrsTokenResult,
)
from app.models.token_request import TokenRequest
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import (
    ClientCertificateInfo,
    ClientCertificateService,
)
from app.services.jwt import JwtService
from app.services.management_api.prs import PRSManagementApi
from app.services.oauth.prs import PrsOAuthService
from app.services.oauth_grants.client_credential_service import ClientCredentialsService

logger = logging.getLogger(__name__)


class PrsClientCredentialsGrantService(ClientCredentialsService):
    def __init__(
        self,
        oauth_service: PrsOAuthService,
        jwt_service: JwtService,
        client_certificate_service: ClientCertificateService,
        management_api_service: PRSManagementApi,
    ) -> None:
        self.oauth_service = oauth_service
        self.jwt_service = jwt_service
        self.client_certificate_service = client_certificate_service
        self.management_api_service = management_api_service

    def process(self, request: Request, form: TokenRequest) -> PrsTokenResult:
        """
        Process a client_credentials grant.
        Raises OAuthInvalidClientError on auth failure.
        """
        cert_info = self.client_certificate_service.resolve(request)

        creds = self._process_oin_cert(
            cert_info,
            form.sanitized_scopes,
            form.target_audience,
            form.org_oin,
        )

        return self._issue_tokens(creds)

    def _process_oin_cert(
        self,
        cert_info: ClientCertificateInfo,
        scope: List[str] | None,
        target_audience: str | None,
        org_oin: str | None,
    ) -> PrsCertCredentials:
        oin = cert_info.oin

        if scope is None:
            log_missing_scope(logger)
            raise OAuthInvalidClientError("Scope is required")

        if oin is None:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "oin number missing from certificate",
                error_reason="oin_missing_from_certificate",
            )
            raise OAuthInvalidClientError("Oin is required")

        if target_audience is None:
            log_missing_target_audience(logger)
            raise OAuthInvalidClientError("Target audience is required")

        if not self.jwt_service.validate_audience(target_audience):
            log_target_audience_not_recognized(logger, target_audience=target_audience)
            raise OAuthInvalidClientError("Target audience not recognized")

        if org_oin is None:
            log_missing_authorized_role(logger)
            raise OAuthInvalidClientError("Org URA is required")

        registered_scopes = self.management_api_service.resolve(
            oin=cert_info.oin, common_name=cert_info.common_name, org_oin=org_oin
        )
        if registered_scopes is None:
            Log.event(
                logger,
                Log.URA_NOT_FOUND,
                "No URA found for OIN and Source-ID",
                # PRS has no URA in scope; oin is kept for the console/debug view only.
                oin=oin,
            )
            raise OAuthInvalidClientError("OIN not recognized")

        if not registered_scopes.valid_target(scope):
            log_invalid_scope(logger, scope=(" ".join(scope)))
            raise OAuthInvalidClientError("Scope not recognized")

        extra_claims = PrsExtraClaims(
            org_oin=org_oin,
        )

        return PrsCertCredentials(
            oin=oin,
            fingerprint=cert_info.fingerprint,
            granted_scope=(" ").join(scope),
            extra_claims=extra_claims,
            target_audience=target_audience,
        )

    def _issue_tokens(self, creds: PrsCertCredentials) -> PrsTokenResult:
        logger.debug("generating access token with scopes: %r", creds.granted_scope)

        access_token = self.oauth_service.generate_token(
            target_aud=creds.target_audience or "",
            scopes=creds.granted_scope,
            fingerprint=creds.fingerprint,
            oin=creds.oin,
            extra_claims=creds.extra_claims,
        )

        log_token_issued(
            logger,
            self.oauth_service,
            oin=creds.oin.value,
            client_id=Log.hash_thumbprint(creds.fingerprint),
        )

        return PrsTokenResult(
            access_token=access_token,
            scope=creds.granted_scope,
            oin=creds.oin.value,
        )
