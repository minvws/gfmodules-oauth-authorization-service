import logging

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
            form.scope,
            form.target_audience,
            form.mandate_id,
        )

        return self._issue_tokens(request, creds)

    def _process_oin_cert(
        self,
        cert_info: ClientCertificateInfo,
        scope: str | None,
        target_audience: str | None,
        mandate_id: str | None,
    ) -> PrsCertCredentials:
        oin = cert_info.oin

        if scope is None:
            log_missing_scope(logger)
            raise OAuthInvalidClientError("Scope is required for certificates.")

        if not self.jwt_service.validate_scope(scope):
            log_invalid_scope(logger, scope=scope)
            raise OAuthInvalidClientError("Scope not recognized")

        if oin is None:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "oin number missing from certificate",
            )
            raise OAuthInvalidClientError("oin is required for certificates.")

        if target_audience is None:
            log_missing_target_audience(logger)
            raise OAuthInvalidClientError("Target audience is required for certificates.")

        if not self.jwt_service.validate_audience(target_audience):
            log_target_audience_not_recognized(logger, target_audience=target_audience)
            raise OAuthInvalidClientError("Target audience not recognized")

        if mandate_id is None:
            log_missing_authorized_role(logger)
            raise OAuthInvalidClientError("Mandate id is required for certificates")

        registered_scopes = self.management_api_service.resolve(
            oin=cert_info.oin, common_name=cert_info.common_name, mandate_id=mandate_id
        )
        if registered_scopes is None:
            Log.event(
                logger,
                Log.URA_NOT_FOUND,
                "No URA found for OIN and Source-ID",
                resgitered_scopes=registered_scopes,
                oin=oin,
            )
            raise OAuthInvalidClientError("OIN or Source-ID not recognized")

        extra_claims = PrsExtraClaims(
            mandate_id=mandate_id,
        )

        return PrsCertCredentials(
            oin=oin,
            fingerprint=cert_info.fingerprint,
            granted_scope=scope,
            extra_claims=extra_claims,
            target_audience=target_audience,
        )

    def _issue_tokens(self, request: Request, creds: PrsCertCredentials) -> PrsTokenResult:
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
            request,
            self.oauth_service,
            oin=creds.oin.value,
            client_id=Log.hash_thumbprint(creds.fingerprint),
        )

        return PrsTokenResult(
            access_token=access_token,
            scope=creds.granted_scope,
            oin=creds.oin.value,
        )
