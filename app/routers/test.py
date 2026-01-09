import logging

from fastapi import APIRouter, Request
from starlette.responses import JSONResponse

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["Test endpoint"],
    prefix="/test",
)


@router.get(
    "/endpoint",
    summary="Endpoint with OAuth2 access token required",
    response_model=None,
)
def endpoint(request: Request) -> JSONResponse:
    """
    Endpoint that requires a valid OAuth2 access token.
    Note that authentication is handled by a router dependency and you can access
    the valid authentication information through request.state.auth
    """
    content = {
        "message": "Access to protected endpoint granted.",
        "scope": request.state.auth.scope,
        "ura_number": str(request.state.auth.ura_number),
    }
    return JSONResponse(status_code=200, content=content)
