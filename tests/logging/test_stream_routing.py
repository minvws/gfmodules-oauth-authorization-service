"""Integration tests for per-field stream routing.

Wires up the APP (stroom 2) and SIEM (stroom 3) handlers the same way
``LogConfigBuilder`` does and asserts each stream only receives the fields the
NVI-AUTH spec assigns to it.
"""

import io
import json
import logging
from typing import Any, Iterator

import pytest

from app.logging.context import correlation_id_var, endpoint_var, ip_var, method_var, request_id_var
from app.logging.events import Log
from app.logging.filters import AppFilter, LoggingStreams, SiemFilter
from app.logging.formatter import JsonFormatter


@pytest.fixture
def streams() -> Iterator[tuple[logging.Logger, io.StringIO, io.StringIO]]:
    app_buf, siem_buf = io.StringIO(), io.StringIO()

    app_handler = logging.StreamHandler(app_buf)
    app_handler.addFilter(AppFilter())
    app_handler.setFormatter(JsonFormatter(include_traces=False, stream=LoggingStreams.APP))

    siem_handler = logging.StreamHandler(siem_buf)
    siem_handler.addFilter(SiemFilter())
    siem_handler.setFormatter(JsonFormatter(include_traces=False, stream=LoggingStreams.SIEM))

    logger = logging.getLogger("app.test_stream_routing")
    logger.setLevel(logging.DEBUG)
    logger.handlers = [app_handler, siem_handler]
    logger.propagate = False

    tokens = [
        request_id_var.set("req-1"),
        ip_var.set("10.0.0.1"),
        endpoint_var.set("/token"),
        method_var.set("POST"),
        correlation_id_var.set("corr-1"),
    ]
    try:
        yield logger, app_buf, siem_buf
    finally:
        logger.handlers = []
        request_id_var.reset(tokens[0])
        ip_var.reset(tokens[1])
        endpoint_var.reset(tokens[2])
        method_var.reset(tokens[3])
        correlation_id_var.reset(tokens[4])


def _messages(buf: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line)["message"] for line in buf.getvalue().splitlines()]


def test_ca_not_known_withholds_subject_dn_from_siem(
    streams: tuple[logging.Logger, io.StringIO, io.StringIO],
) -> None:
    logger, app_buf, siem_buf = streams
    Log.event(
        logger,
        Log.AUTH_CA_NOT_KNOWN,
        "ca not trusted",
        cert_issuer_dn="C=NL,CN=Issuer",
        cert_subject_dn="C=NL,CN=Subject",
    )

    app_msg = _messages(app_buf)[0]
    siem_msg = _messages(siem_buf)[0]

    # APP (stroom 2) gets issuer + subject + endpoint
    assert app_msg["cert_issuer_dn"] == "C=NL,CN=Issuer"
    assert app_msg["cert_subject_dn"] == "C=NL,CN=Subject"
    assert app_msg["endpoint"] == "/token"

    # SIEM (stroom 3) gets issuer + endpoint, but NOT the subject DN
    assert siem_msg["cert_issuer_dn"] == "C=NL,CN=Issuer"
    assert siem_msg["endpoint"] == "/token"
    assert "cert_subject_dn" not in siem_msg

    # correlation metadata is retained in both
    for msg in (app_msg, siem_msg):
        assert msg["request_id"] == "req-1"
        assert msg["ip"] == "10.0.0.1"
        assert msg["correlation_id"] == "corr-1"


def test_oin_validation_failed_drops_endpoint_from_siem(
    streams: tuple[logging.Logger, io.StringIO, io.StringIO],
) -> None:
    logger, app_buf, siem_buf = streams
    Log.event(logger, Log.OIN_VALIDATION_FAILED, "oin invalid", oin_value_presented="bad-oin")

    app_msg = _messages(app_buf)[0]
    siem_msg = _messages(siem_buf)[0]

    assert app_msg["oin_value_presented"] == "bad-oin"
    assert app_msg["endpoint"] == "/token"  # endpoint allowed for APP

    assert siem_msg["oin_value_presented"] == "bad-oin"
    assert "endpoint" not in siem_msg  # endpoint NOT in SIEM allow-list for 108


def test_invalid_request_drops_method_and_ura_from_siem(
    streams: tuple[logging.Logger, io.StringIO, io.StringIO],
) -> None:
    logger, app_buf, siem_buf = streams
    Log.event(
        logger,
        Log.AUTH_INVALID_REQUEST,
        "bad request",
        error_reason="scope_missing",
        ura_number="12345678",
    )

    app_msg = _messages(app_buf)[0]
    siem_msg = _messages(siem_buf)[0]

    # APP keeps error_reason, ura_number, endpoint, method
    assert app_msg["error_reason"] == "scope_missing"
    assert app_msg["ura_number"] == "12345678"
    assert app_msg["method"] == "POST"

    # SIEM only keeps error_reason + endpoint
    assert siem_msg["error_reason"] == "scope_missing"
    assert siem_msg["endpoint"] == "/token"
    assert "ura_number" not in siem_msg
    assert "method" not in siem_msg


def test_access_request_goes_to_app_only(
    streams: tuple[logging.Logger, io.StringIO, io.StringIO],
) -> None:
    logger, app_buf, siem_buf = streams
    Log.event(logger, Log.ACCESS_REQUEST, "access", status_code=200, duration_ms=5)

    app_msg = _messages(app_buf)[0]
    assert app_msg["endpoint"] == "/token"
    assert app_msg["method"] == "POST"
    # off-spec extras are not forwarded to the stream
    assert "status_code" not in app_msg
    assert "duration_ms" not in app_msg

    # ACCESS_REQUEST is APP-only (stroom 3 == "-")
    assert siem_buf.getvalue() == ""


def test_unfiltered_fields_off_spec_extras_dropped_from_both_streams(
    streams: tuple[logging.Logger, io.StringIO, io.StringIO],
) -> None:
    logger, app_buf, siem_buf = streams
    Log.event(logger, Log.URA_NOT_FOUND, "no ura", ura_number="12345678", oin="00000001000000000001")

    app_msg = _messages(app_buf)[0]
    siem_msg = _messages(siem_buf)[0]

    # ura_number is in both; endpoint only in APP; off-spec `oin` dropped from both streams
    assert app_msg["ura_number"] == "12345678"
    assert app_msg["endpoint"] == "/token"
    assert "oin" not in app_msg

    assert siem_msg["ura_number"] == "12345678"
    assert "endpoint" not in siem_msg
    assert "oin" not in siem_msg
