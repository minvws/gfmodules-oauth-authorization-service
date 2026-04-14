import json
import logging
import sys

from app.logging.json_formatter import JsonFormatter


def _make_record(
    msg: str = "hello",
    level: int = logging.INFO,
    name: str = "app.test",
    **extra: object,
) -> logging.LogRecord:
    record = logging.LogRecord(
        name=name,
        level=level,
        pathname=__file__,
        lineno=1,
        msg=msg,
        args=(),
        exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def _format(record: logging.LogRecord, include_traces: bool = True) -> dict[str, object]:
    return json.loads(JsonFormatter(include_traces=include_traces).format(record))  # type: ignore


def _exc_record() -> logging.LogRecord:
    try:
        raise ValueError("boom")
    except ValueError:
        exc_info = sys.exc_info()
    record = _make_record()
    record.exc_info = exc_info
    return record


def test_formatter_required_fields() -> None:
    result = _format(_make_record("test message", event_id="event-0"))
    assert {"timestamp", "level", "source", "event_description", "event_id", "message"} <= result.keys()
    assert isinstance(result["source"], str)
    assert ":" in str(result["source"])  # module:lineno format
    assert isinstance(result["message"], dict)
    assert result["event_id"] == "event-0"


def test_formatter_message_and_level() -> None:
    result = _format(_make_record("example_descr", level=logging.WARNING))
    assert result["event_description"] == "example_descr"
    assert result["level"] == "WARNING"


def test_formatter_control_chars_stripped() -> None:
    assert _format(_make_record("bad\x00msg\x1f"))["event_description"] == "badmsg"


def test_formatter_output_is_valid_json() -> None:
    assert isinstance(_format(_make_record()), dict)


def test_formatter_exception_included_when_include_traces_true() -> None:
    result = _format(_exc_record(), include_traces=True)
    msg = result["message"]
    assert isinstance(msg, dict)
    assert "exception" in msg
    assert "ValueError" in str(msg["exception"])


def test_formatter_exception_suppressed_when_include_traces_false() -> None:
    result = _format(_exc_record(), include_traces=False)
    assert "exception" not in result["message"]  # type: ignore[operator]


def test_formatter_access_log_fields_included() -> None:
    record = _make_record(method="GET", path="/health", status_code=200, duration_ms=42)
    result = _format(record)
    msg = result["message"]
    assert msg["method"] == "GET"  # type: ignore[index]
    assert msg["path"] == "/health"  # type: ignore[index]
    assert msg["status_code"] == 200  # type: ignore[index]
    assert msg["duration_ms"] == 42  # type: ignore[index]


def test_formatter_stack_info_included_when_include_traces_true() -> None:
    record = _make_record()
    record.stack_info = "stack line 1\nstack line 2"
    result = _format(record, include_traces=True)
    assert "stack_info" in result["message"]  # type: ignore[operator]


def test_formatter_stack_info_suppressed_when_include_traces_false() -> None:
    record = _make_record()
    record.stack_info = "stack line 1\nstack line 2"
    result = _format(record, include_traces=False)
    assert "stack_info" not in result["message"]  # type: ignore[operator]


def test_formatter_context_vars_included() -> None:
    from app.logging.context import client_trace_id_var, ip_var, request_id_var

    t1 = request_id_var.set("req-123")
    t2 = ip_var.set("10.0.0.1")
    t3 = client_trace_id_var.set("trace-abc")
    try:
        result = _format(_make_record())
        msg = result["message"]
        assert msg["request_id"] == "req-123"  # type: ignore[index]
        assert msg["ip"] == "10.0.0.1"  # type: ignore[index]
        assert msg["client_trace_id"] == "trace-abc"  # type: ignore[index]
    finally:
        request_id_var.reset(t1)
        ip_var.reset(t2)
        client_trace_id_var.reset(t3)


def test_formatter_accepted_extra_keys_included() -> None:
    record = _make_record(client_id="my-client", scope="openid", error_reason="invalid_grant")
    result = _format(record)
    msg = result["message"]
    assert msg["client_id"] == "my-client"  # type: ignore[index]
    assert msg["scope"] == "openid"  # type: ignore[index]
    assert msg["error_reason"] == "invalid_grant"  # type: ignore[index]


def test_formatter_accept_all_keys_includes_all_record_attrs() -> None:
    record = _make_record(custom_key="custom_value", another_key=123)
    formatter = JsonFormatter(include_traces=False, accept_all_keys=True)
    result = json.loads(formatter.format(record))
    msg = result["message"]
    assert msg["custom_key"] == "custom_value"
    assert msg["another_key"] == 123


def test_formatter_accept_all_keys_serializes_non_json_types_in_args() -> None:
    class DummyValue:
        def __str__(self) -> str:
            return "dummy"

    record = _make_record("value=%s")
    record.args = (DummyValue(),)

    formatter = JsonFormatter(include_traces=False, accept_all_keys=True)
    result = json.loads(formatter.format(record))

    assert result["event_description"] == "value=dummy"
    assert result["message"]["args"] == ["dummy"]
