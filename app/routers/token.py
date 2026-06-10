import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse

from app.dependencies import get_client_credentials_grant_service
from app.logging.utils import log_invalid_request
from app.models.token_request import CLIENT_CREDENTIALS, TokenRequest
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.oauth_grants.client_credential_service import (
    ClientCredentialsGrantService,
)

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["Token endpoints"],
    prefix="/token",
)


@router.post(
    "",
    summary="Creates a new token",
    response_model=None,
)
def oauth_token(
    request: Request,
    credentials_grant: Annotated[ClientCredentialsGrantService, Depends(get_client_credentials_grant_service)],
    form: Annotated[TokenRequest, Form()],
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access tokens.
    """
    logger.debug("received token request (grant_type=%r)", form.grant_type)

    if form.grant_type != CLIENT_CREDENTIALS:
        log_invalid_request(logger, reason="unsupported grant type", grant_type=form.grant_type)
        return JSONResponse(
            status_code=400,
            content={
                "error": "unsupported_grant_type",
                "error_description": "The grant type is not supported.",
            },
        )

    try:
        result = credentials_grant.process(request, form)
    except OAuthInvalidClientError as e:
        return JSONResponse(
            status_code=401,
            content={"error": "invalid_client", "error_description": e.description},
            headers={"WWW-Authenticate": 'Basic realm="oauth"'},
        )

    except Exception:
        logger.exception("failed to generate tokens during token grant.")
        return JSONResponse(
            status_code=500,
            content={
                "error": "server_error",
                "error_description": "Failed to generate tokens.",
            },
        )

    return JSONResponse(
        status_code=200,
        content={
            "token_type": "Bearer",
            "access_token": result.access_token,
            "scope": result.scope,
        },
    )
