import logging

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from typing_extensions import Annotated

from app import dependencies
from app.db.db import Database

logger = logging.getLogger(__name__)
router = APIRouter()


def ok_or_error(value: bool) -> str:
    return "ok" if value else "error"


@router.get("/health")
def health(db: Annotated[Database, Depends(dependencies.get_database)]) -> JSONResponse:
    logger.info("Checking database health")

    components = {
        "database": ok_or_error(db.is_healthy()),
    }
    healthy = ok_or_error(all(value == "ok" for value in components.values()))
    content = {"status": healthy, "components": components}
    if healthy == "ok":
        return JSONResponse(content=content)
    logger.warning(f"Some components unhealthy: {components}")
    return JSONResponse(
        status_code=503,
        content=content,
    )
