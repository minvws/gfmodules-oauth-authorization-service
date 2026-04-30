import logging
from logging.config import dictConfig
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app import container
from app.config import get_config
from app.logging.config_builder import LogConfigBuilder
from app.logging.middleware import RequestContextMiddleware
from app.routers.default import router as default_router
from app.routers.health import router as health_router
from app.routers.oauth import router as oauth_router
from app.routers.well_known import router as well_known_router
from app.stats import StatsdMiddleware

_logger = logging.getLogger(__name__)


def get_uvicorn_params() -> dict[str, Any]:
    config = get_config()

    kwargs = {
        "host": config.uvicorn.host,
        "port": config.uvicorn.port,
        "reload": config.uvicorn.reload,
        "reload_delay": config.uvicorn.reload_delay,
        "reload_dirs": config.uvicorn.reload_dirs,
        "factory": True,
        "log_config": None,
        "access_log": False,
    }
    if (
        config.uvicorn.use_ssl
        and config.uvicorn.ssl_base_dir is not None
        and config.uvicorn.ssl_cert_file is not None
        and config.uvicorn.ssl_key_file is not None
    ):
        kwargs["ssl_keyfile"] = config.uvicorn.ssl_base_dir + "/" + config.uvicorn.ssl_key_file
        kwargs["ssl_certfile"] = config.uvicorn.ssl_base_dir + "/" + config.uvicorn.ssl_cert_file
    return kwargs


def run() -> None:
    uvicorn.run("app.application:create_fastapi_app", **get_uvicorn_params())


def application_init() -> None:
    setup_logging()


def create_fastapi_app() -> FastAPI:
    application_init()
    fastapi = setup_fastapi()

    return fastapi


def setup_logging() -> None:
    config = get_config()
    loglevel = config.app.loglevel.upper()
    if loglevel not in logging.getLevelNamesMapping():
        raise ValueError(f"Invalid loglevel {loglevel}")

    if any(env in config.app.environment.lower() for env in ["dev", "test"]):
        logging.basicConfig(
            level=logging.getLevelNamesMapping()[loglevel],
            datefmt="%m/%d/%Y %I:%M:%S %p",
        )
    else:
        log_config = LogConfigBuilder(
            loglevel=loglevel,
            siem_path=config.logging.siem_path,
            public_inspect_path=config.logging.public_inspect_path,
            access_path=config.logging.access_path,
            stacktrace_path=config.logging.stacktrace_path,
            debug_path=config.logging.debug_path,
        ).build()
        dictConfig(log_config)


def setup_fastapi() -> FastAPI:
    config = get_config()

    fastapi = (
        FastAPI(
            docs_url=config.uvicorn.docs_url,
            redoc_url=config.uvicorn.redoc_url,
            root_path=config.uvicorn.root_path,
            title="OAuth API",
            summary="API for the OAuth Authorization Service",
            description="This API provides the endpoints to retrieve an OAuth Authorization Token",
        )
        if config.uvicorn.swagger_enabled
        else FastAPI(docs_url=None, redoc_url=None)
    )
    container.configure()

    routers = [
        default_router,
        health_router,
        oauth_router,
        well_known_router,
    ]
    for router in routers:
        fastapi.include_router(router)

    @fastapi.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        _logger.exception("unhandled exception", exc_info=exc)
        return JSONResponse(status_code=500, content={"error": "internal_server_error"})

    if config.stats.enabled:
        fastapi.add_middleware(StatsdMiddleware, module_name=config.stats.module_name or "default")

    fastapi.add_middleware(RequestContextMiddleware)

    return fastapi
