import hashlib
import logging
from typing import Optional

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse
from uzireader.uziserver import UziServer

from app import dependencies
from app.models.ura import UraNumber
from app.mtls import generate_fingerprint
from app.services.ca import CaService
from app.services.jwks import JwksService
from app.services.jwt import ALLOWED_SCOPES, JwtService
from app.services.oauth import OAuthService
from app.utils import scope_to_list

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["OAuth endpoints"],
    prefix="/oauth",
)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class JsonException(Exception):
    def __init__(self, response: JSONResponse):
        self.response = response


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


@router.get(
    "/.well-known/oauth-authorization-server",
    summary="OAuth2 Authorization Server Metadata",
    response_model=None,
)
def oauth_well_known(
    oauth_service: OAuthService = Depends(dependencies.get_oauth_service),
) -> JSONResponse:
    """
    OAuth2 Authorization Server Metadata endpoint.
    """
    metadata = oauth_service.get_well_known_metadata()
    return JSONResponse(status_code=200, content=metadata)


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
    oauth_service: OAuthService = Depends(dependencies.get_oauth_service),
    jwks_service: JwksService = Depends(dependencies.get_jwks_service),
    jwt_service: JwtService = Depends(dependencies.get_jwt_service),
    ca_service: CaService = Depends(dependencies.get_ca_service),
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access and refresh tokens.
    """
    if grant_type == "refresh_token":
        return _process_refresh_token(
            refresh_token or "",
            oauth_service,
            jwks_service,
        )
    elif grant_type == "client_credentials":
        return _process_client_credentials(
            request,
            target_audience,
            client_assertion_type,
            client_assertion,
            scope,
            oauth_service,
            jwks_service,
            jwt_service,
            ca_service,
        )
    else:
        logger.error("Unsupported grant type: %s", grant_type)
        return JSONResponse(
            status_code=400,
            content={"error": "unsupported_grant_type", "error_description": "The grant type is not supported."},
        )


def _process_refresh_token(
    refresh_token: str,
    oauth_service: OAuthService,
    jwks_service: JwksService,
) -> JSONResponse:
    """
    Processes the refresh token grant type.
    """

    # Find the (valid) refresh token in the database
    token_hash = hashlib.sha256(refresh_token.encode("ascii")).hexdigest()
    refresh_token_entry = oauth_service.validate_refresh_token(token_hash)
    if not refresh_token_entry:
        logger.error("Invalid or expired refresh token.")
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_grant", "error_description": "The refresh token is invalid or expired."},
        )

    logger.debug(
        "Refreshing access token for URA number: %s with scope: %s",
        refresh_token_entry.ura_number,
        refresh_token_entry.scopes,
    )

    # Create new access / refresh token with the active signing key
    kid = jwks_service.get_active_kid()
    private_key = jwks_service.get_private_key(kid)
    (access_token, refresh_token) = oauth_service.generate_tokens(
        UraNumber(refresh_token_entry.ura_number),
        refresh_token_entry.audience or "",
        refresh_token_entry.scopes,
        refresh_token_entry.mtls_x5t_s256,
        kid,
        private_key,
    )

    # Make sure we delete the old refresh token
    oauth_service.delete_refresh_token(refresh_token_entry)

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "scope": scope_to_list(refresh_token_entry.scopes),
        },
    )


def _process_client_credentials(
    request: Request,
    target_audience: Optional[str],
    client_assertion_type: Optional[str],
    client_assertion: Optional[str],
    scope: Optional[str],
    oauth_service: OAuthService,
    jwks_service: JwksService,
    jwt_service: JwtService,
    ca_service: CaService,
) -> JSONResponse:
    """
    Processes the client credentials grant type. There can be two types of credentials:

        1. UZI server certificates: These do not require OAuth validation. The scope and audience are taken from the request.
        2. LDN server certificates: These require OAuth validation. The URA number, scope, and audience are taken from
           the validated JWT.
    """
    if ca_service.is_uzi_server_certificate(request):
        # UZI server certificates do not require OAuth validation. We get the scope and target audience directly from
        # the request.
        cert_pem = ca_service.get_pem_from_request(request)
        if cert_pem is None:
            logger.error("Failed to extract UZI server certificate from request.")
            return invalid_client("Failed to extract UZI server certificate from request.")
        uzi_data = UziServer(verify="SUCCESS", cert=cert_pem)
        ura_number = uzi_data["SubscriberNumber"]
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))

        # If we connect without a JWT, the caller requests scope in the request
        if scope is None:
            logger.error("Scope is required for UZI server certificates.")
            return invalid_client("Scope is required for UZI server certificates.")

        if not jwt_service.validate_scope(scope):
            logger.error(
                f"Scope {scope} not in allowed scopes: {ALLOWED_SCOPES}",
            )
            return invalid_client("Scope not recognized")
        granted_scope = scope

    elif ca_service.is_ldn_server_certificate(request):
        # LDN server certificates require OAuth validation
        try:
            if client_assertion_type != CLIENT_ASSERTION_TYPE:
                logger.error("Unsupported client_assertion_type: %s", client_assertion_type)
                return invalid_client("client_assertion_type missing or unsupported.")

            claims = jwt_service.validate(client_assertion, request)
            ura_number = claims["sub"]
            fingerprint = claims["cnf"]["x5t#S256"]
            granted_scope = claims["scope"]
            target_audience = claims["target_audience"]

        except JsonException as e:
            logger.error("OAuth validation failed for LDN certificate.")
            return e.response

    else:
        logger.error("Unknown client certificate authority.")
        return invalid_client("Unknown client certificate authority.")

    logger.debug("Generating access token for URA number: %s with scope: %s", ura_number, granted_scope)

    # Create new access / refresh token with the active signing key
    kid = jwks_service.get_active_kid()
    private_key = jwks_service.get_private_key(kid)
    (access_token, refresh_token) = oauth_service.generate_tokens(
        ura_number, target_audience or "", granted_scope, fingerprint, kid, private_key
    )

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "scope": scope_to_list(granted_scope),
        },
    )
