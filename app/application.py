import json
import logging
import os
import signal
import sys
from contextlib import asynccontextmanager
from logging.config import dictConfig
from pathlib import Path
from types import TracebackType
from typing import Any, AsyncIterator, cast

import uvicorn
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from app import container
from app.auth import get_auth_ctx
from app.config import ConfigApp, get_config
from app.logging.config_builder import LogConfigBuilder
from app.logging.events import Log
from app.logging.middleware import RequestContextMiddleware, bind_request_context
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

_shutdown_reason: str = "graceful"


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
    _install_excepthook()
    _install_signal_handlers()


def create_fastapi_app() -> FastAPI:
    application_init()
    try:
        fastapi = setup_fastapi()
    except Exception as exc:
        Log.event(
            logger,
            Log.SYS_UNHANDLED_EXCEPTION,
            "Unhandled exception during application startup",
            exc_info=exc,
            error_type=type(exc).__name__,
        )
        raise

    return fastapi


def setup_logging() -> None:
    config = get_config()
    loglevel = config.app.loglevel.upper()
    if loglevel not in logging.getLevelNamesMapping():
        raise ValueError(f"Invalid loglevel {loglevel}")

    log_config = LogConfigBuilder(
        loglevel=loglevel,
        logging_config=config.logging,
    ).build()
    dictConfig(log_config)


def _read_version() -> str:
    path = Path(__file__).parent.parent / "version.json"
    try:
        with open(path, "r") as fh:
            data = json.load(fh)
            return str(data.get("version", "unknown"))
    except (FileNotFoundError, json.JSONDecodeError):
        return "unknown"


def _install_excepthook() -> None:
    """Route uncaught exceptions through our own logging so the traceback stays in the
    debug stream only. Without this, Python prints the traceback to stderr and
    it leaks into stdout logs."""

    def _hook(
        exc_type: type[BaseException],
        exc_value: BaseException,
        exc_tb: TracebackType | None,
    ) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        global _shutdown_reason
        _shutdown_reason = "crash"
        Log.event(
            logger,
            Log.SYS_APP_CRASHED,
            "Application crashed: uncaught exception",
            exc_info=(exc_type, exc_value, exc_tb),
            error_type=exc_type.__name__,
            version=_read_version(),
        )

    sys.excepthook = _hook


def _install_signal_handlers() -> None:
    """Record the shutdown reason then delegate to the previously-installed
    handler (typically uvicorn's), so we don't disrupt graceful shutdown."""

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous = signal.getsignal(sig)
        except (ValueError, OSError):
            continue

        def _make_handler(signum: int, prev: Any) -> Any:
            def _handler(s: int, frame: Any) -> None:
                global _shutdown_reason
                _shutdown_reason = f"signal:{signal.Signals(signum).name}"
                if callable(prev):
                    prev(s, frame)

            return _handler

        try:
            signal.signal(sig, _make_handler(sig, previous))
        except (ValueError, OSError):
            pass


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    global _shutdown_reason
    _emit_app_started(get_config().app)
    try:
        yield
    finally:
        if _shutdown_reason != "crash":
            Log.event(
                logger,
                Log.SYS_APP_STOPPED,
                "Application stopped",
                shutdown_reason=_shutdown_reason,
                version=_read_version(),
            )


def _emit_app_started(conf: ConfigApp) -> None:
    cfg = get_config()
    Log.event(
        logger,
        Log.SYS_APP_STARTED,
        "Application started",
        version=_read_version(),
        config_path=os.environ.get(_CONFIG_ENV, _DEFAULT_CONFIG_PATH),
        management_api_mock_enabled=cfg.management_api.mock_enabled,
    )


def _oauth_exceptions(request: Request, exc: Exception) -> JSONResponse:
    oauth_error: OAuthError = cast(OAuthError, exc)
    Log.event(
        logger,
        Log.AUTH_INVALID_REQUEST,
        message=oauth_error.description,
        code=oauth_error.code,
        status_code=oauth_error.status_code,
        error_reason="Validation error on token request",
    )
    return JSONResponse(
        status_code=oauth_error.status_code, content={"error": oauth_error.code, "details": oauth_error.description}
    )


def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    # This handler runs in ServerErrorMiddleware, outside RequestContextMiddleware, so the
    # per-request context has already been torn down; rebind it to log and answer with it.
    with bind_request_context(request) as context:
        Log.event(
            logger,
            Log.SYS_UNHANDLED_EXCEPTION,
            "Unhandled exception",
            exc_info=exc,
            error_type=type(exc).__name__,
            endpoint=request.url.path,
            method=request.method,
        )
        response = JSONResponse(status_code=500, content={"error": "Internal server error"})
        if context is not None:
            context.apply_to(response)
        return response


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

    fastapi.add_middleware(
        RequestContextMiddleware,
        correlation_id_expected=config.logging.correlation_id_expected,
    )

    fastapi.add_exception_handler(Exception, _unhandled_exception_handler)
    fastapi.add_exception_handler(OAuthError, _oauth_exceptions)

    return fastapi
