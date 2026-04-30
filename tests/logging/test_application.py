import asyncio
import json
import signal
import sys
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from app import application
from app.config import Config
from app.logging.events import (
    SYS_APP_CRASHED,
    SYS_APP_STARTED,
    SYS_APP_STOPPED,
    SYS_UNHANDLED_EXCEPTION,
)


def test_unhandled_exception_handler_logs_and_returns_500(
    mocker: MockerFixture,
) -> None:
    request = MagicMock()
    request.url.path = "/boom"
    request.method = "GET"
    exc = RuntimeError("explode")
    log_event = mocker.patch("app.application.log_event")

    response = application._unhandled_exception_handler(request, exc)

    assert response.status_code == 500
    assert json.loads(response.body) == {"error": "Internal server error"}  # type: ignore
    log_event.assert_called_once_with(
        application.logger,
        SYS_UNHANDLED_EXCEPTION,
        "Unhandled exception",
        exc_info=exc,
        error_type="RuntimeError",
        endpoint="/boom",
        method="GET",
    )


def test_lifespan_logs_shutdown_reason_on_exit(use_config: Config, mocker: MockerFixture) -> None:
    log_event = mocker.patch("app.application.log_event")
    mocker.patch("app.application._read_version", return_value="9.9.9")
    application._shutdown_reason = "graceful"

    async def _exercise() -> None:
        async with application._lifespan(MagicMock()):
            pass

    asyncio.run(_exercise())

    log_event.assert_any_call(
        application.logger,
        SYS_APP_STOPPED,
        "Application stopped",
        shutdown_reason="graceful",
        version="9.9.9",
    )


def test_emit_app_started_logs_sys_app_started(use_config: Config, mocker: MockerFixture) -> None:
    mocker.patch("app.application._read_version", return_value="1.2.3")
    log_event = mocker.patch("app.application.log_event")

    application._emit_app_started(use_config.app)

    log_event.assert_called_once_with(
        application.logger,
        SYS_APP_STARTED,
        "Application started",
        version="1.2.3",
        config_path=mocker.ANY,
        environment=use_config.app.environment,
        ldn_uzi_enabled=use_config.oauth.ldn_uzi_enabled,
        oin_enabled=use_config.oauth.oin_enabled,
    )


def test_excepthook_logs_sys_app_crashed_for_uncaught_exception(
    mocker: MockerFixture,
) -> None:
    mocker.patch("app.application._read_version", return_value="9.9.9")
    log_event = mocker.patch("app.application.log_event")
    previous_excepthook = sys.excepthook
    try:
        application._install_excepthook()
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            sys.excepthook(*sys.exc_info())
    finally:
        sys.excepthook = previous_excepthook

    assert application._shutdown_reason == "crash"
    assert log_event.call_count == 1
    args, kwargs = log_event.call_args
    assert args[0] is application.logger
    assert args[1] is SYS_APP_CRASHED
    assert args[2] == "Application crashed: uncaught exception"
    assert kwargs["error_type"] == "RuntimeError"
    assert kwargs["version"] == "9.9.9"
    assert kwargs["exc_info"] is not None


def test_create_fastapi_app_logs_sys_unhandled_exception_on_startup_failure(
    mocker: MockerFixture,
) -> None:
    mocker.patch("app.application.application_init")
    exc = RuntimeError("startup boom")
    mocker.patch("app.application.setup_fastapi", side_effect=exc)
    log_event = mocker.patch("app.application.log_event")

    with pytest.raises(RuntimeError):
        application.create_fastapi_app()

    log_event.assert_called_once_with(
        application.logger,
        SYS_UNHANDLED_EXCEPTION,
        "Unhandled exception during application startup",
        exc_info=exc,
        error_type="RuntimeError",
    )


def test_signal_handler_sets_shutdown_reason_and_lifespan_logs_signal(
    use_config: Config, mocker: MockerFixture
) -> None:
    mocker.patch("app.application._read_version", return_value="9.9.9")
    log_event = mocker.patch("app.application.log_event")
    application._shutdown_reason = "graceful"

    previous = signal.getsignal(signal.SIGTERM)
    try:
        application._install_signal_handlers()
        installed = signal.getsignal(signal.SIGTERM)
        assert callable(installed)
        installed(signal.SIGTERM, None)
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert application._shutdown_reason == "signal:SIGTERM"

    async def _exercise() -> None:
        async with application._lifespan(MagicMock()):
            pass

    asyncio.run(_exercise())

    log_event.assert_any_call(
        application.logger,
        SYS_APP_STOPPED,
        "Application stopped",
        shutdown_reason="signal:SIGTERM",
        version="9.9.9",
    )


def test_excepthook_skips_keyboard_interrupt(mocker: MockerFixture) -> None:
    log_event = mocker.patch("app.application.log_event")
    previous_excepthook = sys.excepthook
    default_hook = mocker.patch("sys.__excepthook__")
    try:
        application._install_excepthook()
        try:
            raise KeyboardInterrupt()
        except KeyboardInterrupt:
            sys.excepthook(*sys.exc_info())
    finally:
        sys.excepthook = previous_excepthook

    log_event.assert_not_called()
    default_hook.assert_called_once()
