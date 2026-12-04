import logging
import time
import uuid
from typing import Any

from jwcrypto import jwt

from app.config import ConfigOAuth
from app.logging.utils import log_token_issued
from app.models.auth.context import AuthContext
from app.models.external_id import ExternalId
from app.models.registration_result import RegistrationResult
from app.models.token_request import CLIENT_CREDENTIALS, TokenRequest
from app.models.token_response import TokenResponse
from app.oauth_exceptions import (
    OAuthInvalidClientError,
    OAuthInvalidGrantType,
    OAuthInvalidRequestError,
)
from app.services.jwks import SIGNING_ALGORITHM, JwksService
from app.services.management_api.api import ManagementApiService
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    RegistrationNotFoundError,
)

logger = logging.getLogger(__name__)


class OAuthService:
    def __init__(
        self,
        config: ConfigOAuth,
        jwks_service: JwksService,
        management_api_service: ManagementApiService,
        allowed_audiences: set[str],
    ) -> None:
        self.config = config
        self.jwks_service = jwks_service
        self.management_api_service = management_api_service
        self.allowed_audiences = allowed_audiences

    def validate_and_get_token(self, auth_context: AuthContext, token_request: TokenRequest) -> TokenResponse:
        organization_external_id, registration_result, extra_claims = self._validate(auth_context, token_request)
        response = self._generate_token(
            auth_context, token_request, organization_external_id, registration_result, extra_claims
        )
        log_token_issued(
            logger,
            client_domain=registration_result.matched_domain,
            target_audience=token_request.target_audience,
            scope=token_request.scope,
            access_token_lifetime_seconds=self.config.access_token_lifetime_seconds,
        )
        return response

    def _organization_external_id(self, token_request: TokenRequest) -> ExternalId:
        """
        A bare organization_external_id gets the configured type of this deployment (ura for the NVI, oin for the
        PRS), until clients send external ids only.
        """
        try:
            return ExternalId.with_default_type(
                token_request.organization_external_id, self.config.default_external_id_type
            )
        except (TypeError, ValueError) as error:
            raise OAuthInvalidRequestError(description=f"invalid organization_external_id: {error}")

    def _validate(
        self, auth_context: AuthContext, token_request: TokenRequest
    ) -> tuple[ExternalId, RegistrationResult, dict[str, str]]:
        token_request_context: dict[str, str] = token_request.model_extra if token_request.model_extra else {}

        if token_request.grant_type != CLIENT_CREDENTIALS:
            raise OAuthInvalidGrantType(description="unsupported grant type")

        if token_request.target_audience not in self.allowed_audiences:
            raise OAuthInvalidClientError(description="target audience not allowed for this client")

        organization_external_id = self._organization_external_id(token_request)

        try:
            registration_result = self.management_api_service.resolve(
                organization_external_id=organization_external_id,
                client_id=token_request.client_id,
                certificate_organization_identifier=auth_context.certificate_organization_identifier,
                client_domains=auth_context.client_domains,
                token_request_context=token_request_context,
            )
        except RegistrationNotFoundError as error:
            raise OAuthInvalidClientError(description=str(error))
        except InvalidRequestFieldsError as error:
            raise OAuthInvalidRequestError(description=str(error))

        if not set(token_request.sanitized_scopes).issubset(registration_result.allowed_scopes):
            raise OAuthInvalidClientError(
                "Requested scopes are not registered for requested organization for this client"
            )
        return (
            organization_external_id,
            registration_result,
            {
                **token_request_context,
                "organization_name": registration_result.organization_name,
            },
        )

    def _generate_token(
        self,
        auth_context: AuthContext,
        token_request: TokenRequest,
        organization_external_id: ExternalId,
        registration_result: RegistrationResult,
        extra_claims: dict[str, str],
    ) -> TokenResponse:
        """
        Generate an OAuth2 access token
        """
        now = int(time.time())
        kid = self.jwks_service.get_active_kid()
        signing_key = self.jwks_service.get_signing_key(kid)

        logger.debug(
            "issuing access token (kid=%s, aud=%r, scope=%r, lifetime=%ds)",
            kid,
            token_request.target_audience,
            token_request.scope,
            self.config.access_token_lifetime_seconds,
        )

        # Extra claims are merged first so that they can never override the claims the
        # authorization server is authoritative for (issuer, audience, subject, lifetime, ...).
        payload: dict[str, Any] = {
            **extra_claims,
            "iss": self.config.base_url,
            "aud": token_request.target_audience,
            "sub": organization_external_id,
            "client_id": str(token_request.client_id),
            "act": {
                "sub": auth_context.certificate_organization_identifier,
                "cn": registration_result.matched_domain,
            },
            "scope": token_request.scope,
            "iat": now,
            "nbf": now,
            "exp": now + self.config.access_token_lifetime_seconds,
            "jti": str(uuid.uuid4()),
        }

        headers = {"alg": SIGNING_ALGORITHM, "kid": kid, "typ": "JWT"}
        access_token = jwt.JWT(header=headers, claims=payload)
        access_token.make_signed_token(signing_key)

        return TokenResponse(
            access_token=access_token.serialize(),
            scope=token_request.scope,
        )

    def get_well_known_metadata(self) -> dict[str, Any]:
        base_url = self.config.base_url or ""

        return {
            "issuer": f"{base_url}",
            "token_endpoint": f"{base_url}/token",
            "jwks_uri": f"{base_url}/jwks.json",
            "grant_types_supported": ["client_credentials"],
            # Clients authenticate with mTLS only (RFC 8705 tls_client_auth, enforced by the
            # gateway). Issued tokens are plain bearer tokens: they carry no cnf claim, so
            # certificate binding must not be advertised.
            "token_endpoint_auth_methods_supported": ["tls_client_auth"],
            "token_endpoint_auth_signing_alg_values_supported": [SIGNING_ALGORITHM],
        }
