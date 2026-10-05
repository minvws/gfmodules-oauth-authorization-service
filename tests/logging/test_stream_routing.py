import logging
from collections.abc import Callable
from contextlib import ExitStack
from typing import Any

import gfmodules.logging as gflog
import pytest
from gfmodules.logging import LogEvent, LoggingStreams, bind_context
from gfmodules.logging.testing import assert_fields_absent, capture_stream

from app.logging.events import Log

_LOGGER_NAME = "app.test_stream_routing"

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
                }
            ):
                gflog.emit(logger, event, message, fields={**fields})
        return captured

    return _emit


def test_ca_not_known_withholds_the_subject_dn_from_siem(route: Route) -> None:
    streams = route(
        Log.AUTH_CA_NOT_KNOWN,
        "ca not trusted",
        cert_issuer_dn="C=NL,CN=Issuer",
        cert_subject_dn="C=NL,CN=Subject",
    )
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["cert_issuer_dn"] == "C=NL,CN=Issuer"
    assert app["cert_subject_dn"] == "C=NL,CN=Subject"
    assert app["endpoint"] == "/token"

    assert siem["cert_issuer_dn"] == "C=NL,CN=Issuer"
    assert siem["endpoint"] == "/token"
    assert_fields_absent([siem], "cert_subject_dn")


def test_correlation_metadata_survives_the_allow_list_on_every_stream(route: Route) -> None:
    streams = route(Log.AUTH_CA_NOT_KNOWN, "ca not trusted", cert_issuer_dn="C=NL,CN=Issuer")

    for message in (streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]):
        assert message["request_id"] == "req-1"
        assert message["ip"] == "10.0.0.1"
        assert message["correlation_id"] == "corr-1"


def test_oin_validation_failure_reaches_siem(route: Route) -> None:
    streams = route(Log.OIN_VALIDATION_FAILED, "oin invalid", oin_value_presented="bad-oin")
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["oin_value_presented"] == "bad-oin"
    assert app["endpoint"] == "/token"

    assert siem["oin_value_presented"] == "bad-oin"
    assert siem["endpoint"] == "/token"


def test_an_invalid_request_keeps_the_ura_out_of_siem(route: Route) -> None:
    streams = route(
        Log.AUTH_INVALID_REQUEST,
        "bad request",
        error_reason="scope_missing",
        ura_number="12345678",
    )
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["error_reason"] == "scope_missing"
    assert app["ura_number"] == "12345678"
    assert app["method"] == "POST"

    assert siem["error_reason"] == "scope_missing"
    assert siem["endpoint"] == "/token"
    assert siem["method"] == "POST"
    assert_fields_absent([siem], "ura_number")


def test_fields_no_stream_allow_lists_reach_neither(route: Route) -> None:
    streams = route(Log.URA_NOT_FOUND, "no ura", ura_number="12345678", oin="00000001000000000001")
    app, siem = streams[LoggingStreams.APP][0], streams[LoggingStreams.SIEM][0]

    assert app["ura_number"] == "12345678"
    assert app["endpoint"] == "/token"
    assert siem["ura_number"] == "12345678"
    assert siem["endpoint"] == "/token"
    assert_fields_absent([app, siem], "oin")


def test_the_access_record_reaches_app_only_and_now_carries_status_and_duration(route: Route) -> None:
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


def test_nothing_reaches_the_public_inspect_stream(route: Route) -> None:
    streams = route(Log.TOKEN_ISSUED, "token issued", client_id="client-1")

    assert streams[LoggingStreams.PUBLIC_INSPECT] == []
