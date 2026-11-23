import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import JSONResponse

from app.dependencies import get_oauth_service
from app.logging.context import bind_token_requester
from app.logging.utils import log_invalid_request, log_token_generation_failed
from app.models.token_request import TokenRequest
from app.oauth_exceptions import OAuthError
from app.services.oauth.oauth_service import OAuthService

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
    oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
    token_request: Annotated[TokenRequest, Form()],
) -> JSONResponse:
    """
    OAuth2 token endpoint. Validates OAuth client and generates access tokens.
    """
    bind_token_requester(token_request)
    logger.debug("received token request (grant_type=%r)", token_request.grant_type)

    try:
        result = oauth_service.validate_and_get_token(request.state.auth, token_request)
    except OAuthError as e:
        log_invalid_request(logger, reason=e.description)
        return JSONResponse(status_code=e.status_code, content={"error": e.code, "error_description": e.description})
    except Exception as e:  # noqa: BLE001
        log_token_generation_failed(logger, e)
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
