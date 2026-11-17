import logging
from collections.abc import Callable
from contextlib import ExitStack
from typing import Any

import gfmodules.logging as gflog
import pytest
from gfmodules.logging import LogEvent, LoggingStreams, bind_context
from gfmodules.logging.testing import assert_fields_absent, capture_stream

from app.logging.events import CERTIFICATE_ORGANIZATION_IDENTIFIER, Log

_LOGGER_NAME = "app.test_stream_routing"
_ORGANIZATION_IDENTIFIER = "00000001123456780000"

Streams = dict[LoggingStreams, list[dict[str, Any]]]
Route = Callable[..., Streams]


@pytest.fixture
def route() -> Route:
    logger = logging.getLogger(_LOGGER_NAME)

    def _emit(event: LogEvent, message: str, **fields: Any) -> Streams:
        captured: Streams = {}
        with ExitStack() as stack:
            for stream in LoggingStreams:
                captured[stream] = stack.enter_context(capture_stream(stream, _LOGGER_NAME))
            with bind_context(
                {
                    "request_id": "req-1",
                    "ip": "10.0.0.1",
                    "correlation_id": "corr-1",
                    "endpoint": "/token",
                    "method": "POST",
                    CERTIFICATE_ORGANIZATION_IDENTIFIER.name: _ORGANIZATION_IDENTIFIER,
                }
            ):
                gflog.emit(logger, event, message, fields={**fields})
        return captured

    return _emit


def test_correlation_metadata_survives_the_allow_list_on_every_stream(route: Route) -> None:
    streams = route(Log.AUTH_INVALID_REQUEST, "bad request", error_reason="scope_missing")

    for message in (streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]):
        assert message["request_id"] == "req-1"
        assert message["ip"] == "10.0.0.1"
        assert message["correlation_id"] == "corr-1"


def test_an_organization_identifier_validation_failure_reaches_siem(route: Route) -> None:
    streams = route(Log.ORG_IDENTIFIER_VALIDATION_FAILED, "organization identifier invalid")
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app[CERTIFICATE_ORGANIZATION_IDENTIFIER.name] == _ORGANIZATION_IDENTIFIER
    assert app["endpoint"] == "/token"

    assert siem[CERTIFICATE_ORGANIZATION_IDENTIFIER.name] == _ORGANIZATION_IDENTIFIER
    assert siem["endpoint"] == "/token"


def test_an_invalid_request_routes_its_reason_to_app_and_siem(route: Route) -> None:
    streams = route(Log.AUTH_INVALID_REQUEST, "bad request", error_reason="scope_missing")
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["error_reason"] == "scope_missing"
    assert app["method"] == "POST"

    assert siem["error_reason"] == "scope_missing"
    assert siem["endpoint"] == "/token"
    assert siem["method"] == "POST"
    assert_fields_absent([app, siem], CERTIFICATE_ORGANIZATION_IDENTIFIER.name)


def test_the_access_record_reaches_app_only_with_status_and_duration(route: Route) -> None:
    streams = route(Log.ACCESS_REQUEST, "access", status_code=200, duration_ms=5)

    app = streams[LoggingStreams.APP][0]
    assert app["endpoint"] == "/token"
    assert app["method"] == "POST"
    assert app["status_code"] == 200
    assert app["duration_ms"] == 5

    assert streams[LoggingStreams.SIEM] == []


def test_a_missing_correlation_id_reaches_the_app_stream_only(route: Route) -> None:
    streams = route(Log.SYS_MISSING_CORRELATION_ID, "no correlation id")

    assert streams[LoggingStreams.APP][0]["endpoint"] == "/token"
    assert streams[LoggingStreams.SIEM] == []
