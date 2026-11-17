import logging
from collections.abc import Callable
from contextlib import ExitStack
from typing import Any

import gfmodules.logging as gflog
import pytest
from gfmodules.logging import LogEvent, LoggingStreams, bind_context, declared_events
from gfmodules.logging.testing import capture_stream

from app.logging.events import (
    CERTIFICATE_ORGANIZATION_IDENTIFIER,
    CLIENT_DOMAINS,
    CLIENT_ID,
    REPRESENTED_ORGANIZATION_IDENTIFIER,
    Log,
)

_LOGGER_NAME = "app.test_stream_routing"
_ORGANIZATION_IDENTIFIER = "00000001123456780000"
_REQUESTER = {
    CERTIFICATE_ORGANIZATION_IDENTIFIER.name: _ORGANIZATION_IDENTIFIER,
    CLIENT_DOMAINS.name: "client.example",
    CLIENT_ID.name: "11111111-1111-1111-1111-111111111111",
    REPRESENTED_ORGANIZATION_IDENTIFIER.name: "00000002123456780000",
}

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
                    **_REQUESTER,
                }
            ):
                gflog.emit(logger, event, message, fields={**fields})
        return captured

    return _emit


def _requester_in(message: dict[str, Any]) -> dict[str, Any]:
    return {name: message.get(name) for name in _REQUESTER}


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


def test_an_invalid_request_routes_its_reason_and_requester_to_app_and_siem(route: Route) -> None:
    streams = route(Log.AUTH_INVALID_REQUEST, "bad request", error_reason="scope_missing")
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["error_reason"] == "scope_missing"
    assert app["method"] == "POST"

    assert siem["error_reason"] == "scope_missing"
    assert siem["endpoint"] == "/token"
    assert siem["method"] == "POST"

    assert _requester_in(app) == _REQUESTER
    assert _requester_in(siem) == _REQUESTER


def test_the_access_record_reaches_app_only_with_status_and_duration(route: Route) -> None:
    streams = route(Log.ACCESS_REQUEST, "access", status_code=200, duration_ms=5)

    app = streams[LoggingStreams.APP][0]
    assert app["endpoint"] == "/token"
    assert app["method"] == "POST"
    assert app["status_code"] == 200
    assert app["duration_ms"] == 5
    assert _requester_in(app) == _REQUESTER

    assert streams[LoggingStreams.SIEM] == []


@pytest.mark.parametrize(("name", "event"), list(declared_events(Log)))
def test_every_event_names_the_requester_on_every_stream_it_reaches(route: Route, name: str, event: LogEvent) -> None:
    streams = route(event, name)

    for stream in event.streams:
        assert _requester_in(streams[stream][0]) == _REQUESTER


def test_a_missing_correlation_id_reaches_the_app_stream_only(route: Route) -> None:
    streams = route(Log.SYS_MISSING_CORRELATION_ID, "no correlation id")

    assert streams[LoggingStreams.APP][0]["endpoint"] == "/token"
    assert streams[LoggingStreams.SIEM] == []
