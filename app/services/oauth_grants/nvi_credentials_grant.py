import logging
from typing import List

from fastapi import Request

from app.logging.events import Log
from app.logging.utils import (
    log_invalid_request,
    log_invalid_scope,
    log_missing_scope,
    log_missing_target_audience,
    log_target_audience_not_recognized,
    log_token_issued,
)
from app.models.token_grants import NviCertCredentials, NviExtraClaims, NviTokenResult
from app.models.token_request import TokenRequest
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import (
    ClientCertificateInfo,
    ClientCertificateService,
)
from app.services.jwt import JwtService
from app.services.management_api.nvi import NVIManagementApi
from app.services.oauth.nvi import NVIOAuthService
from app.services.oauth_grants.client_credential_service import ClientCredentialsService

logger = logging.getLogger(__name__)


class NviClientCredentialsGrantService(ClientCredentialsService):
    def __init__(
        self,
        oauth_service: NVIOAuthService,
        jwt_service: JwtService,
        client_certificate_service: ClientCertificateService,
        management_api_service: NVIManagementApi,
    ) -> None:
        self.oauth_service = oauth_service
        self.jwt_service = jwt_service
        self.client_certificate_service = client_certificate_service
        self.management_api_service = management_api_service

    def process(self, request: Request, form: TokenRequest) -> NviTokenResult:
        """
        Process a client_credentials grant.
        Raises OAuthInvalidClientError on auth failure.
        """
        cert_info = self.client_certificate_service.resolve(request)

        creds = self._process_oin_cert(
            cert_info=cert_info,
            scope=form.sanitized_scopes,
            target_audience=form.target_audience,
            org_ura=form.org_ura,
        )

        return self._issue_tokens(creds)

    def _process_oin_cert(
        self,
        cert_info: ClientCertificateInfo,
        scope: List[str] | None,
        target_audience: str | None,
        org_ura: str | None,
    ) -> NviCertCredentials:
        oin = cert_info.oin

        if scope is None:
            log_missing_scope(logger)
            raise OAuthInvalidClientError("Scope is required")

        if target_audience is None:
            log_missing_target_audience(logger)
            raise OAuthInvalidClientError("Target audience is required")

        if org_ura is None:
            log_invalid_request(logger, "Organization Ura missing from request headers")
            raise OAuthInvalidClientError("Organization Ura is required")

        if not self.jwt_service.validate_audience(target_audience):
            log_target_audience_not_recognized(logger, target_audience=target_audience)
            raise OAuthInvalidClientError("Target audience not recognized")

        registerd_scopes = self.management_api_service.resolve(
            oin=cert_info.oin, common_name=cert_info.common_name, org_ura=org_ura
        )
        if registerd_scopes is None:
            Log.event(
                logger,
                Log.URA_NOT_FOUND,
                "No URA found for OIN and Source-ID",
                ura_number=org_ura,
                # oin is kept for the console/debug view only (not in the stream allow-list).
                oin=oin,
            )
            raise OAuthInvalidClientError("OIN not recognized")

        if not registerd_scopes.valid_target(scope):
            log_invalid_scope(logger, scope=(" ".join(scope)))
            raise OAuthInvalidClientError("Scope not recognized")

        extra_claims = NviExtraClaims(
            oin=oin, source_id=registerd_scopes.source_id, organization_name=registerd_scopes.organization_name
        )

        return NviCertCredentials(
            ura_number=UraNumber(org_ura),
            fingerprint=cert_info.fingerprint,
            granted_scope=(" ").join(scope),
            extra_claims=extra_claims,
            target_audience=target_audience,
        )

    def _issue_tokens(self, creds: NviCertCredentials) -> NviTokenResult:
        logger.debug("generating access token with scopes: %r", creds.granted_scope)

        access_token = self.oauth_service.generate_token(
            target_aud=creds.target_audience or "",
            ura_number=creds.ura_number,
            fingerprint=creds.fingerprint,
            scopes=creds.granted_scope,
            extra_claims=creds.extra_claims,
        )

        source_identifier = creds.extra_claims.source_id if creds.extra_claims else None
        log_token_issued(
            logger,
            self.oauth_service,
            ura_number=str(creds.ura_number),
            source_identifier=source_identifier,
            client_id=Log.hash_thumbprint(creds.fingerprint),
        )

        return NviTokenResult(
            access_token=access_token,
            scope=creds.granted_scope,
            ura_number=str(creds.ura_number),
        )
