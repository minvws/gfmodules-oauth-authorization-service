import hashlib
import logging
from typing import Optional

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse
from uzireader.uziserver import UziServer

from app import dependencies
from app.config import get_config
from app.logging.filters import LoggingStreams
from app.models.oin import OinNumber
from app.models.ura import UraNumber
from app.mtls import generate_fingerprint
from app.services.ca import CaService
from app.services.jwks import JwksService
from app.services.jwt import JsonException, JwtService
from app.services.oauth import OAuthInvalidClientError, OAuthService
from app.services.oin import OinService

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["OAuth endpoints"],
    prefix="/oauth",
)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def _log_token_issued(
    request: Request,
    oauth_service: OAuthService,
    ura_number: str,
) -> None:
    logger.info(
        "token issued",
        extra={
            "event_id": "094450",
            "stream": [LoggingStreams.APP, LoggingStreams.SIEM],
            "endpoint": request.url.path,
            "method": request.method,
            "ura_number": ura_number,
            "token_lifetime_seconds": oauth_service.config.access_token_lifetime_seconds,
        },
    )


def invalid_client(msg: str = "invalid_client") -> JSONResponse:
    """
    Returns a 401 Unauthorized response for invalid client errors.
    """
    return JSONResponse(
        status_code=401,
        content={"error": "invalid_client", "error_description": msg},
        headers={"WWW-Authenticate": 'Basic realm="oauth"'},
    )


@router.get(
    "/jwks.json",
    summary="OAuth2 JSON Web Key Set",
    response_model=None,
)
def oauth_jwks(
    jwks_service: JwksService = Depends(dependencies.get_jwks_service),
) -> JSONResponse:
    """
    OAuth2 JSON Web Key Set endpoint.
    """
    jwks = jwks_service.get_jwks()
    return JSONResponse(status_code=200, content=jwks)


@router.post(
    "/token",
    summary="Creates a new token",
    response_model=None,
)
def oauth_token(
    request: Request,
    grant_type: str = Form(...),
    target_audience: Optional[str] = Form(None),
    scope: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    client_assertion_type: Optional[str] = Form(None),
    client_assertion: Optional[str] = Form(None),
    source_id: Optional[str] = Form(None),
    oauth_service: OAuthService = Depends(dependencies.get_oauth_service),
    jwks_service: JwksService = Depends(dependencies.get_jwks_service),
    jwt_service: JwtService = Depends(dependencies.get_jwt_service),
    ca_service: CaService = Depends(dependencies.get_ca_service),
    oin_service: OinService = Depends(dependencies.get_oin_service),
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access and refresh tokens.
    """
    if grant_type == "refresh_token":
        return _process_refresh_token(
            request,
            refresh_token or "",
            oauth_service,
            jwks_service,
            oin_service,
            ca_service,
        )
    elif grant_type == "client_credentials":
        return _process_client_credentials(
            request,
            target_audience,
            client_assertion_type,
            client_assertion,
            scope,
            source_id,
            oauth_service,
            jwks_service,
            jwt_service,
            ca_service,
            oin_service,
        )
    else:
        logger.error("unsupported grant type: %r", grant_type)
        return JSONResponse(
            status_code=400,
            content={"error": "unsupported_grant_type", "error_description": "The grant type is not supported."},
        )


def _process_refresh_token(
    request: Request,
    token: str,
    oauth_service: OAuthService,
    jwks_service: JwksService,
    oin_service: OinService,
    ca_service: CaService,
) -> JSONResponse:
    """
    Processes the refresh token grant type.
    """
    # Find the (valid) refresh token in the database
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    try:
        refresh_token_entry = oauth_service.validate_refresh_token(token_hash)
    except OAuthInvalidClientError:
        logger.error("invalid or expired refresh token.")
        return invalid_client("The refresh token is invalid or expired.")

    extra_claims: dict[str, str] | None = None
    config = get_config()

    if config.oauth.oin_enabled:
        (is_oin_cert, oin_number) = ca_service.is_oin_certificate(request)
        if not is_oin_cert:
            logger.error("failed to extract OIN certificate from request.")
            return invalid_client("Failed to extract OIN certificate from request.")
        if not isinstance(oin_number, OinNumber):
            logger.error("invalid OIN number extracted from certificate: %r", oin_number)
            return invalid_client("Failed to extract valid OIN number from certificate.")

        # Validate OIN is still active
        ura_scope = oin_service.find_oin(oin_number)
        if ura_scope is None:
            logger.error("OIN %r is inactive.", oin_number)
            return invalid_client("The OIN is inactive.")
        if refresh_token_entry.oin_number != str(oin_number):
            logger.error(
                "OIN mismatch during refresh: cert %r, stored %r",
                oin_number,
                refresh_token_entry.oin_number,
            )
            return invalid_client("OIN mismatch.")
        extra_claims = {
            "oin": refresh_token_entry.oin_number or "",
            "ura": refresh_token_entry.ura_number,
            "source_id": refresh_token_entry.source_id or "",
            "authorized_role": "authorized_role",  # @TODO: needs to be implemented correctly
        }
        logger.debug("adding OIN claims to refresh token: %r", extra_claims)

    logger.debug(
        "refreshing access token with scopes: %r",
        refresh_token_entry.scopes,
    )

    try:
        kid = jwks_service.get_active_kid()
        private_key = jwks_service.get_private_key(kid)
        (access_token, new_refresh_token) = oauth_service.generate_tokens(
            UraNumber(refresh_token_entry.ura_number),
            refresh_token_entry.audience,
            refresh_token_entry.scopes,
            refresh_token_entry.mtls_x5t_s256,
            kid,
            private_key,
            extra_claims=extra_claims,
            oin_number=refresh_token_entry.oin_number,
            source_id=refresh_token_entry.source_id,
        )
    except Exception:
        logger.exception("failed to generate tokens during refresh token grant.")
        return JSONResponse(
            status_code=500,
            content={"error": "server_error", "error_description": "Failed to generate tokens."},
        )

    # Delete old refresh token only after new tokens are successfully generated
    try:
        oauth_service.delete_refresh_token(refresh_token_entry)
    except Exception:
        logger.exception(
            "failed to delete old refresh token for URA number: %r. Token may still be valid.",
            refresh_token_entry.ura_number,
        )

    _log_token_issued(
        request,
        oauth_service,
        refresh_token_entry.ura_number,
    )

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "scope": refresh_token_entry.scopes,
        },
    )


def _process_client_credentials(
    request: Request,
    target_audience: Optional[str],
    client_assertion_type: Optional[str],
    client_assertion: Optional[str],
    scope: Optional[str],
    source_id: Optional[str],
    oauth_service: OAuthService,
    jwks_service: JwksService,
    jwt_service: JwtService,
    ca_service: CaService,
    oin_service: OinService,
) -> JSONResponse:
    """
    Processes the client credentials grant type. There can be three types of credentials:

        1. UZI server certificates: These do not require OAuth validation. The scope and audience are taken from the request.
        2. LDN server certificates: These require OAuth validation. The URA number, scope, and audience are taken from
           the validated JWT.
        3. OIN certificates. These will contain an OIN number in the subject.
    """
    config = get_config()
    extra_claims: dict[str, str] | None = None
    token_oin_number: str | None = None
    token_source_id: str | None = None

    if config.oauth.oin_enabled:
        (is_oin_cert, oin_number) = ca_service.is_oin_certificate(request)
        if not is_oin_cert:
            return invalid_client("Failed to extract OIN certificate from request.")

        certs = ca_service.get_pem_from_request(request)
        if not certs:
            logger.error("failed to extract OIN certificate from request.")
            return invalid_client("Failed to extract OIN certificate from request.")

        cert_pem = certs[0]
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))

        if scope is None:
            logger.error("scope is required for OIN certificates.")
            return invalid_client("Scope is required for OIN certificates.")

        if not jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            return invalid_client("Scope not recognized")

        if oin_number is None:
            logger.error("oin_number is required for OIN certificates.")
            return invalid_client("oin_number is required for OIN certificates.")

        res = oin_service.find_oin(oin_number)
        if res is None:
            logger.error("failed to find OIN number: %r", oin_number)
            return invalid_client("OIN number not recognized")

        ura_number = res[0]
        granted_scope = res[1]

        token_oin_number = str(oin_number)
        token_source_id = str(source_id) if source_id else None
        extra_claims = {
            "oin": token_oin_number,
            "ura": str(ura_number),
            "source_id": str(source_id),
            "authorized_role": "authorized_role",  # @TODO: needs to be implemented correctly
        }

    elif config.oauth.ldn_uzi_enabled and ca_service.is_uzi_server_certificate(request):
        certs = ca_service.get_pem_from_request(request)

        if not certs:
            logger.error("failed to extract UZI server certificate from request.")
            return invalid_client("Failed to extract UZI server certificate from request.")

        cert_pem = certs[0]
        uzi_data = UziServer(verify="SUCCESS", cert=cert_pem)
        ura_number = UraNumber(uzi_data["SubscriberNumber"])
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))

        if scope is None:
            logger.error("scope is required for UZI server certificates.")
            return invalid_client("Scope is required for UZI server certificates.")

        if target_audience is None:
            logger.error("target audience is required for UZI server certificates.")
            return invalid_client("Target audience is required for UZI server certificates.")

        if not jwt_service.validate_scope(scope):
            logger.error("scope %r not in allowed scopes", scope)
            return invalid_client("Scope not recognized")

        granted_scope = scope

    elif config.oauth.ldn_uzi_enabled and ca_service.is_ldn_server_certificate(request):
        try:
            if client_assertion_type != CLIENT_ASSERTION_TYPE:
                logger.error("missing or unsupported client_assertion_type")
                return invalid_client("Missing or unsupported client_assertion_type.")
            if not client_assertion:
                logger.error("missing or unsupported client_assertion")
                return invalid_client("Missing or unsupported client_assertion.")

            claims = jwt_service.validate(client_assertion, request)
            ura_number = UraNumber(claims["sub"])
            fingerprint = claims["cnf"]["x5t#S256"]
            granted_scope = claims["scope"]
            target_audience = claims["target_audience"]
        except JsonException as e:
            logger.error("OAuth validation failed for LDN certificate: %r", str(e))
            return invalid_client("OAuth validation failed for LDN certificate.")

    else:
        logger.error("unknown client certificate authority.")
        return invalid_client("Unknown client certificate authority.")

    logger.debug("generating access token with scopes: %r", granted_scope)

    try:
        kid = jwks_service.get_active_kid()
        private_key = jwks_service.get_private_key(kid)
        (access_token, new_refresh_token) = oauth_service.generate_tokens(
            ura_number,
            target_audience or "",
            granted_scope,
            fingerprint,
            kid,
            private_key,
            extra_claims=extra_claims,
            oin_number=token_oin_number,
            source_id=token_source_id,
        )
    except Exception:
        logger.exception("failed to generate tokens during client credentials grant.")
        return JSONResponse(
            status_code=500,
            content={"error": "server_error", "error_description": "Failed to generate tokens."},
        )

    _log_token_issued(
        request,
        oauth_service,
        str(ura_number),
    )

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "scope": granted_scope,
        },
    )
