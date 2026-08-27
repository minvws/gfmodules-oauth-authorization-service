import logging
from typing import Annotated, Dict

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

    components: Dict[str, str] = {
        "management_api": ok_or_error(management_api_service.is_healthy()),
    }
    healthy = ok_or_error(all(value == "ok" for value in components.values()))
    content = {"status": healthy, "components": components}
    if healthy == "ok":
        return JSONResponse(content=content)
    unhealthy = [name for name, status in components.items() if status != "ok"]
    gflog.emit(
        logger,
        Log.HEALTH_UNHEALTHY,
        "Health check unhealthy",
        fields={
            "component": ",".join(unhealthy),
            "status": "error",
            "error_detail": f"unhealthy components: {', '.join(unhealthy)}",
        },
    )
    return JSONResponse(
        status_code=503,
        content=content,
    )
