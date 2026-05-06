import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse

from app.dependencies import get_client_credentials_grant_service, get_jwks_service, get_refresh_token_grant_service
from app.logging.utils import log_target_audience_not_recognized
from app.models.token_request import GrantType, TokenRequest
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
    logger.debug("received JWKS request")
    jwks = jwks_service.get_jwks()
    return JSONResponse(status_code=200, content=jwks)


@router.post(
    "/token",
    summary="Creates a new token",
    response_model=None,
)
def oauth_token(
    request: Request,
    refresh_grant: Annotated[RefreshTokenGrantService, Depends(get_refresh_token_grant_service)],
    credentials_grant: Annotated[ClientCredentialsGrantService, Depends(get_client_credentials_grant_service)],
    form: Annotated[TokenRequest, Form()],
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access and refresh tokens.
    """
    logger.debug("received token request (grant_type=%r)", form.grant_type)

    try:
        match form.grant_type:
            case GrantType.REFRESH_TOKEN:
                result = refresh_grant.process(request, form.refresh_token or "")
            case GrantType.CLIENT_CREDENTIALS:
                result = credentials_grant.process(request, form)
            case _:
                log_target_audience_not_recognized(logger, target_audience=form.grant_type.value)
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "unsupported_grant_type",
                        "error_description": "The grant type is not supported.",
                    },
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
