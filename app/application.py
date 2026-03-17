import logging
import logging.handlers
from logging.config import dictConfig
from typing import Any

import uvicorn
from fastapi import FastAPI

from app import container
from app.config import get_config
from app.logging.json_formatter import LogConfigBuilder
from app.logging.middleware import RequestContextMiddleware
from app.routers.default import router as default_router
from app.routers.health import router as health_router
from app.routers.oauth import router as oauth_router
from app.routers.well_known import router as well_known_router
from app.stats import StatsdMiddleware

_queue_listener: logging.handlers.QueueListener | None = None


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
    global _queue_listener
    config = get_config()
    loglevel = config.app.loglevel.upper()
    if loglevel not in logging.getLevelNamesMapping():
        raise ValueError(f"Invalid loglevel {loglevel}")
    log_config, listener = LogConfigBuilder(
        environment=config.app.environment,
        stream_paths=config.logging.stream_paths,
        loglevel=loglevel,
        handler_type=config.logging.handler_type,
    ).build()
    dictConfig(log_config)
    if listener:
        listener.start()
        _queue_listener = listener


def teardown_logging() -> None:
    if _queue_listener:
        _queue_listener.stop()


def setup_fastapi() -> FastAPI:
    config = get_config()

    fastapi = (
        FastAPI(
            docs_url=config.uvicorn.docs_url,
            redoc_url=config.uvicorn.redoc_url,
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

    if config.stats.enabled:
        fastapi.add_middleware(StatsdMiddleware, module_name=config.stats.module_name or "default")

    fastapi.add_middleware(RequestContextMiddleware)

    fastapi.add_event_handler("shutdown", teardown_logging)

    return fastapi
