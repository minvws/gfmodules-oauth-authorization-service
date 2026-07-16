import logging

from fastapi import APIRouter, Depends
from starlette.responses import JSONResponse
from typing_extensions import Annotated

from app import dependencies
from app.services.oauth.oauth_service import OAuthService

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["Well known endpoints"],
)


@router.get(
    "/.well-known/oauth-authorization-server",
    summary="OAuth2 Authorization Server Metadata",
    response_model=None,
)
def oauth_well_known(
    oauth_service: Annotated[OAuthService, Depends(dependencies.get_oauth_service)],
) -> JSONResponse:
    """
    OAuth2 Authorization Server Metadata endpoint.
    """
    metadata = oauth_service.get_well_known_metadata()
    return JSONResponse(status_code=200, content=metadata)
