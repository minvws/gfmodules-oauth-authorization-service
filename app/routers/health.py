import logging
from typing import Annotated

import gfmodules.logging as gflog
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.dependencies import get_management_api_service
from app.logging.events import Log
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)
router = APIRouter()


def ok_or_error(value: bool) -> str:
    return "ok" if value else "error"


@router.get("/health")
def health(
    management_api_service: Annotated[ManagementApiService, Depends(get_management_api_service)],
) -> JSONResponse:
    logger.debug("Checking health")

    errors = {"management_api": management_api_service.health_error()}
    components = {name: ok_or_error(error is None) for name, error in errors.items()}
    healthy = all(error is None for error in errors.values())

    for name, error in errors.items():
        if error is not None:
            gflog.emit(
                logger,
                Log.HEALTH_UNHEALTHY,
                "Health check unhealthy",
                fields={"component": name, "status": "error", "error_detail": error},
            )

    return JSONResponse(
        status_code=200 if healthy else 503,
        content={"status": ok_or_error(healthy), "components": components},
    )
