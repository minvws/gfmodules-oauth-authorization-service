import logging
from typing import Annotated

from fastapi import APIRouter, Depends
from starlette.responses import JSONResponse

from app.dependencies import get_jwks_service
from app.services.jwks import JwksService

logger = logging.getLogger(__name__)
router = APIRouter(
    tags=["JWKS endpoints"],
    prefix="/jwks.json",
)


@router.get(
    "",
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
