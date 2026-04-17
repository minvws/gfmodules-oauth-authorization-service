import logging

from fastapi import Request
from uzireader.uziserver import UziServer

from app.config import ConfigOAuth
from app.models.token_grants import CertCredentials, ExtraClaims, TokenResult
from app.models.token_request import TokenRequest
from app.models.ura import UraNumber
from app.mtls import generate_fingerprint
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.ca import CaService
from app.services.jwks import JwksService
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
        jwks_service: JwksService,
        jwt_service: JwtService,
        ca_service: CaService,
        oin_service: OinService,
        oauth_config: ConfigOAuth,
    ) -> None:
        self.oauth_service = oauth_service
        self.jwks_service = jwks_service
        self.jwt_service = jwt_service
        self.ca_service = ca_service
        self.oin_service = oin_service
        self.config = oauth_config

    def process(self, request: Request, form: TokenRequest) -> TokenResult:
        """
        Process a client_credentials grant. Dispatches to the appropriate handler based on
        the certificate type (OIN, UZI server, or LDN server).
        Raises OAuthInvalidClientError on auth failure.
        """
        oin_match = False
        if self.config.oin_enabled:
            oin_match, _ = self.ca_service.is_oin_certificate(request)

        if oin_match:
            creds = self._process_oin_cert(request, form.scope, form.source_id, form.target_audience)
        elif self.config.ldn_uzi_enabled and self.ca_service.is_uzi_server_certificate(request):
            creds = self._process_uzi_cert(request, form.scope, form.target_audience)
        elif self.config.ldn_uzi_enabled and self.ca_service.is_ldn_server_certificate(request):
            creds = self._process_ldn_cert(request, form.client_assertion_type, form.client_assertion)
        else:
            logger.error("unknown client certificate authority.")
            raise OAuthInvalidClientError("Unknown client certificate authority.")

        return self._issue_tokens(request, creds)

    def _process_oin_cert(
        self,
        request: Request,
        scope: str | None,
        source_id: str | None,
        target_audience: str | None,
    ) -> CertCredentials:
        (is_oin_cert, oin_number) = self.ca_service.is_oin_certificate(request)
        if not is_oin_cert:
            raise OAuthInvalidClientError("Failed to extract OIN certificate from request.")

        certs = self.ca_service.get_pem_from_request(request)
        if not certs:
            logger.error("failed to extract OIN certificate from request.")
            raise OAuthInvalidClientError("Failed to extract OIN certificate from request.")

        fingerprint = generate_fingerprint(certs[0].encode("ascii"))

        if scope is None:
            logger.error("scope is required for OIN certificates.")
            raise OAuthInvalidClientError("Scope is required for OIN certificates.")

        if not self.jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            raise OAuthInvalidClientError("Scope not recognized")

        if oin_number is None:
            logger.error("oin_number is required for OIN certificates.")
            raise OAuthInvalidClientError("oin_number is required for OIN certificates.")

        if target_audience is None:
            logger.error("target audience is required for OIN certificates.")
            raise OAuthInvalidClientError("Target audience is required for OIN certificates.")

        ura = self.oin_service.find_oin(oin_number, source_id)
        if ura is None:
            logger.error("failed to find OIN number: %r", oin_number)
            raise OAuthInvalidClientError("OIN number or Source-ID not recognized")

        extra_claims = ExtraClaims(
            oin_number=oin_number,
            source_id=source_id or None,
            authorized_role="authorized_role",  # @TODO: needs to be implemented correctly
        )

        return CertCredentials(
            ura_number=ura,
            fingerprint=fingerprint,
            granted_scope=scope,
            extra_claims=extra_claims,
            target_audience=target_audience,
        )

    def _process_uzi_cert(
        self,
        request: Request,
        scope: str | None,
        target_audience: str | None,
    ) -> CertCredentials:
        certs = self.ca_service.get_pem_from_request(request)
        if not certs:
            logger.error("failed to extract UZI server certificate from request.")
            raise OAuthInvalidClientError("Failed to extract UZI server certificate from request.")

        cert_pem = certs[0]
        uzi_data = UziServer(verify="SUCCESS", cert=cert_pem)
        ura_number = UraNumber(uzi_data["SubscriberNumber"])
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))

        if scope is None:
            logger.error("scope is required for UZI server certificates.")
            raise OAuthInvalidClientError("Scope is required for UZI server certificates.")

        if target_audience is None:
            logger.error("target audience is required for UZI server certificates.")
            raise OAuthInvalidClientError("Target audience is required for UZI server certificates.")

        if not self.jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            raise OAuthInvalidClientError("Scope not recognized")

        return CertCredentials(
            ura_number=ura_number,
            fingerprint=fingerprint,
            granted_scope=scope,
            target_audience=target_audience,
        )

    def _process_ldn_cert(
        self,
        request: Request,
        client_assertion_type: str | None,
        client_assertion: str | None,
    ) -> CertCredentials:
        if client_assertion_type != CLIENT_ASSERTION_TYPE:
            logger.error("missing or unsupported client_assertion_type")
            raise OAuthInvalidClientError("Missing or unsupported client_assertion_type.")
        if not client_assertion:
            logger.error("missing or unsupported client_assertion")
            raise OAuthInvalidClientError("Missing or unsupported client_assertion.")

        try:
            claims = self.jwt_service.validate(client_assertion, request)
        except JsonException as e:
            logger.error("OAuth validation failed for LDN certificate: %r", str(e))
            raise OAuthInvalidClientError("OAuth validation failed for LDN certificate.")

        return CertCredentials(
            ura_number=UraNumber(claims["sub"]),
            fingerprint=claims["cnf"]["x5t#S256"],
            granted_scope=claims["scope"],
            target_audience=claims["target_audience"],
        )

    def _issue_tokens(self, request: Request, creds: CertCredentials) -> TokenResult:
        logger.debug("generating access token with scopes: %r", creds.granted_scope)

        kid = self.jwks_service.get_active_kid()
        private_key = self.jwks_service.get_private_key(kid)
        access_token, new_refresh_token = self.oauth_service.generate_tokens(
            creds.ura_number,
            creds.target_audience or "",
            creds.granted_scope,
            creds.fingerprint,
            kid,
            private_key,
            extra_claims=creds.extra_claims,
        )

        log_token_issued(logger, request, self.oauth_service, str(creds.ura_number))

        return TokenResult(
            access_token=access_token,
            refresh_token=new_refresh_token,
            scope=creds.granted_scope,
            ura_number=str(creds.ura_number),
        )
