import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse

from app.dependencies import get_jwks_service
from app.models.token_request import TokenRequest
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.jwks import JwksService
from app.services.oauth_grants.client_credential_service import ClientCredentialsGrantService
from app.services.oauth_grants.refresh_grant_service import RefreshTokenGrantService

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["OAuth endpoints"],
    prefix="/oauth",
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
    jwks_service: Annotated[JwksService, Depends(get_jwks_service)],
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
    refresh_grant: Annotated[RefreshTokenGrantService, Depends()],
    credentials_grant: Annotated[ClientCredentialsGrantService, Depends()],
    form: Annotated[TokenRequest, Form()],
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access and refresh tokens.
    """
    try:
        if form.grant_type == "refresh_token":
            result = refresh_grant.process(request, form.refresh_token or "")
        elif form.grant_type == "client_credentials":
            result = credentials_grant.process(
                request,
                form.target_audience,
                form.client_assertion_type,
                form.client_assertion,
                form.scope,
                form.source_id,
            )
        else:
            logger.error("unsupported grant type: %r", form.grant_type)
            return JSONResponse(
                status_code=400,
                content={"error": "unsupported_grant_type", "error_description": "The grant type is not supported."},
            )
    except OAuthInvalidClientError as e:
        return invalid_client(e.description)
    except Exception:
        logger.exception("failed to generate tokens during refresh token grant.")
        return JSONResponse(
            status_code=500,
            content={"error": "server_error", "error_description": "Failed to generate tokens."},
        )

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": result.access_token,
            "refresh_token": result.refresh_token,
            "scope": result.scope,
        },
    )
