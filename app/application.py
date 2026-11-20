import json
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import gfmodules.logging as gflog
import uvicorn
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from gfmodules.logging.exceptions import log_unhandled_exception
from gfmodules.logging.middleware import RequestContextMiddleware, restore_request_context

from app import container
from app.auth import get_auth_ctx
from app.config import get_config
from app.logging.events import Log
from app.models.auth.headers import GatewayHeadersError
from app.oauth_exceptions import OAuthError
from app.routers.default import router as default_router
from app.routers.health import router as health_router
from app.routers.jwks import router as jwks_router
from app.routers.token import router as token_router
from app.routers.well_known import router as well_known_router
from app.stats import StatsdMiddleware

logger = logging.getLogger(__name__)

_CONFIG_ENV = "FASTAPI_CONFIG_PATH"
_DEFAULT_CONFIG_PATH = "app.conf"


def get_uvicorn_params() -> dict[str, Any]:
    config = get_config()

    kwargs = {
        "host": config.uvicorn.host,
        "port": config.uvicorn.port,
        "reload": config.uvicorn.reload,
        "reload_delay": config.uvicorn.reload_delay,
        "reload_dirs": config.uvicorn.reload_dirs,
        "factory": True,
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
    gflog.install_excepthook(logger)


def create_fastapi_app() -> FastAPI:
    application_init()
    try:
        fastapi = setup_fastapi()
    except Exception as exc:
        gflog.emit(
            logger,
            Log.SYS_UNHANDLED_EXCEPTION,
            "Unhandled exception during application startup",
            fields={"exception_type": type(exc).__name__},
            exc_info=exc,
        )
        raise

    return fastapi


def setup_logging() -> None:
    config = get_config()
    gflog.configure(config=config.logging, loglevel=config.app.loglevel, catalogue=Log)


def _read_version() -> str:
    path = Path(__file__).parent.parent / "version.json"
    try:
        with open(path, "r") as fh:
            data = json.load(fh)
            return str(data.get("version", "unknown"))
    except (FileNotFoundError, json.JSONDecodeError):
        return "unknown"


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with gflog.lifespan_logging(
        logger,
        version=_read_version(),
        config_path=os.environ.get(_CONFIG_ENV, _DEFAULT_CONFIG_PATH),
        started_fields={"management_api_mock_enabled": get_config().management_api.mock_enabled},
    ):
        yield


def _oauth_exceptions(request: Request, exc: Exception) -> JSONResponse:
    oauth_error: OAuthError = cast(OAuthError, exc)
    gflog.emit(
        logger,
        Log.AUTH_INVALID_REQUEST,
        oauth_error.description,
        fields={
            "code": oauth_error.code,
            "status_code": oauth_error.status_code,
            "error_reason": "Validation error on token request",
        },
    )
    return JSONResponse(
        status_code=oauth_error.status_code,
        # RFC 6749 section 5.2 error response shape, same as the token router returns
        content={"error": oauth_error.code, "error_description": oauth_error.description},
    )


@restore_request_context
def _gateway_headers_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    # The gateway must inject these from the client certificate; reaching this means it was bypassed or is
    # misconfigured. Log only the header names, never their (caller-controlled) values.
    error = cast(GatewayHeadersError, exc)
    gflog.emit(
        logger,
        Log.GATEWAY_HEADERS_INVALID,
        "gateway identity headers are missing or invalid",
        fields={"invalid_headers": error.invalid_headers},
    )
    return JSONResponse(
        status_code=401,
        content={"error": "invalid_client", "error_description": "Unauthorized request"},
    )


@restore_request_context
def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    log_unhandled_exception(logger, request, exc)
    return JSONResponse(status_code=500, content={"error": "Internal server error"})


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
            lifespan=_lifespan,
        )
        if config.uvicorn.swagger_enabled
        else FastAPI(docs_url=None, redoc_url=None, lifespan=_lifespan)
    )
    container.configure()

    routers = [
        default_router,
        health_router,
        well_known_router,
        jwks_router,
    ]

    auth_routers = [token_router]
    for router in routers:
        fastapi.include_router(router)
    for router in auth_routers:
        fastapi.include_router(router, dependencies=[Depends(get_auth_ctx)])

    if config.stats.enabled:
        fastapi.add_middleware(StatsdMiddleware, module_name=config.stats.module_name or "default")

    fastapi.add_middleware(RequestContextMiddleware)

    fastapi.add_exception_handler(Exception, _unhandled_exception_handler)
    fastapi.add_exception_handler(OAuthError, _oauth_exceptions)
    fastapi.add_exception_handler(GatewayHeadersError, _gateway_headers_exception_handler)

    return fastapi
