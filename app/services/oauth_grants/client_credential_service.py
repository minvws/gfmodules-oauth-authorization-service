import logging

from fastapi import Request
from uzireader.uziserver import UziServer

from app.models.token_grants import CertCredentials, ExtraClaims, TokenResult
from app.models.token_request import TokenRequest
from app.models.ura import UraNumber
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.client_certificate import (
    ClientCertificateInfo,
    ClientCertificateService,
)
from app.services.jwt import JsonException, JwtService
from app.services.oauth import OAuthService
from app.services.oauth_grants.utils import log_token_issued
from app.services.oin import OinService

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class ClientCredentialsGrantService:
    def __init__(
        self,
        oauth_service: OAuthService,
        jwt_service: JwtService,
        client_certificate_service: ClientCertificateService,
        oin_service: OinService,
    ) -> None:
        self.oauth_service = oauth_service
        self.jwt_service = jwt_service
        self.client_certificate_service = client_certificate_service
        self.oin_service = oin_service

    def process(self, request: Request, form: TokenRequest) -> TokenResult:
        """
        Process a client_credentials grant. Dispatches to the appropriate handler based on
        the certificate type (OIN, UZI server, or LDN server).
        Raises OAuthInvalidClientError on auth failure.
        """
        cert_info = self.client_certificate_service.resolve(request)
        cert_type = cert_info.cert_type

        if cert_type == "oin":
            creds = self._process_oin_cert(
                cert_info,
                form.scope,
                form.source_id,
                form.target_audience,
                form.authorized_role,
            )
        elif cert_type == "uzi":
            creds = self._process_uzi_cert(cert_info, form.scope, form.target_audience, form.authorized_role)
        elif cert_type == "ldn":
            creds = self._process_ldn_cert(
                request,
                form.client_assertion_type,
                form.client_assertion,
                form.authorized_role,
            )
        else:
            logger.error("unknown client certificate authority.")
            raise OAuthInvalidClientError("Unknown client certificate authority.")

        return self._issue_tokens(request, creds)

    def _process_oin_cert(
        self,
        cert_info: ClientCertificateInfo,
        scope: str | None,
        source_id: str | None,
        target_audience: str | None,
        authorized_role: str | None,
    ) -> CertCredentials:
        oin = cert_info.oin

        if scope is None:
            logger.error("scope is required for OIN certificates.")
            raise OAuthInvalidClientError("Scope is required for OIN certificates.")

        if not self.jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            raise OAuthInvalidClientError("Scope not recognized")

        if oin is None:
            logger.error("oin is required for OIN certificates.")
            raise OAuthInvalidClientError("oin is required for OIN certificates.")

        if target_audience is None:
            logger.error("target audience is required for OIN certificates.")
            raise OAuthInvalidClientError("Target audience is required for OIN certificates.")

        if not self.jwt_service.validate_audience(target_audience):
            logger.error("target audience %r not in allowed audiences", target_audience)
            raise OAuthInvalidClientError("Target audience not recognized")

        if authorized_role is None:
            logger.error("authorized role is required for OIN certificates")
            raise OAuthInvalidClientError("Authorized role is required for OIN certificates")

        ura = self.oin_service.find_oin(oin, source_id)
        if ura is None:
            logger.error("failed to find OIN: %r", oin)
            raise OAuthInvalidClientError("OIN or Source-ID not recognized")

        extra_claims = ExtraClaims(
            oin=oin,
            source_id=source_id or None,
            authorized_role=authorized_role,
        )

        return CertCredentials(
            ura_number=ura,
            fingerprint=cert_info.fingerprint,
            granted_scope=scope,
            extra_claims=extra_claims,
            target_audience=target_audience,
        )

    def _process_uzi_cert(
        self,
        cert_info: ClientCertificateInfo,
        scope: str | None,
        target_audience: str | None,
        authorized_role: str | None,
    ) -> CertCredentials:
        uzi_data = UziServer(verify="SUCCESS", cert=cert_info.cert_pem)
        ura_number = UraNumber(uzi_data["SubscriberNumber"])

        if scope is None:
            logger.error("scope is required for UZI server certificates.")
            raise OAuthInvalidClientError("Scope is required for UZI server certificates.")

        if target_audience is None:
            logger.error("target audience is required for UZI server certificates.")
            raise OAuthInvalidClientError("Target audience is required for UZI server certificates.")

        if not self.jwt_service.validate_audience(target_audience):
            logger.error("target audience %r not in allowed audiences", target_audience)
            raise OAuthInvalidClientError("Target audience not recognized")

        if authorized_role is None:
            logger.error("authorized role is required for UZI certificates")
            raise OAuthInvalidClientError("Authorized role is required for UZI certificates")

        if not self.jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            raise OAuthInvalidClientError("Scope not recognized")

        extra_claims = ExtraClaims(authorized_role=authorized_role)

        return CertCredentials(
            ura_number=ura_number,
            fingerprint=cert_info.fingerprint,
            granted_scope=scope,
            target_audience=target_audience,
            extra_claims=extra_claims,
        )

    def _process_ldn_cert(
        self,
        request: Request,
        client_assertion_type: str | None,
        client_assertion: str | None,
        authorized_role: str | None,
    ) -> CertCredentials:
        if client_assertion_type != CLIENT_ASSERTION_TYPE:
            logger.error("missing or unsupported client_assertion_type")
            raise OAuthInvalidClientError("Missing or unsupported client_assertion_type.")
        if not client_assertion:
            logger.error("missing or unsupported client_assertion")
            raise OAuthInvalidClientError("Missing or unsupported client_assertion.")

        if authorized_role is None:
            logger.error("authorized role is required for LDN certificates")
            raise OAuthInvalidClientError("Authorized role is required for LDN certificates")

        try:
            claims = self.jwt_service.validate(client_assertion, request)
        except JsonException as e:
            logger.error("OAuth validation failed for LDN certificate: %r", str(e))
            raise OAuthInvalidClientError("OAuth validation failed for LDN certificate.")

        extra_claims = ExtraClaims(authorized_role=authorized_role)

        return CertCredentials(
            ura_number=UraNumber(claims["sub"]),
            fingerprint=claims["cnf"]["x5t#S256"],
            granted_scope=claims["scope"],
            target_audience=claims["target_audience"],
            extra_claims=extra_claims,
        )

    def _issue_tokens(self, request: Request, creds: CertCredentials) -> TokenResult:
        logger.debug("generating access token with scopes: %r", creds.granted_scope)

        access_token, refresh_token = self.oauth_service.generate_tokens(
            creds.ura_number,
            creds.target_audience or "",
            creds.granted_scope,
            creds.fingerprint,
            extra_claims=creds.extra_claims,
        )

        log_token_issued(logger, request, self.oauth_service, str(creds.ura_number))

        return TokenResult(
            access_token=access_token,
            refresh_token=refresh_token,
            scope=creds.granted_scope,
            ura_number=str(creds.ura_number),
        )
