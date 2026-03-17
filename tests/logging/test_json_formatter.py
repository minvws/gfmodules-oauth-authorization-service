import json
import logging
import logging.handlers
import queue
import sys
from pathlib import Path

import pytest

from app.logging.context import client_ip_var, client_trace_id_var, request_id_var
from app.logging.json_formatter import JsonFormatter, LogConfigBuilder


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


def _format(record: logging.LogRecord, environment: str = "test") -> dict[str, object]:
    return json.loads(JsonFormatter(environment=environment).format(record))  # type: ignore[no-any-return]


def _exc_record() -> logging.LogRecord:
    try:
        raise ValueError("boom")
    except ValueError:
        exc_info = sys.exc_info()
    record = _make_record()
    record.exc_info = exc_info
    return record


def test_formatter_required_fields() -> None:
    result = _format(_make_record("test message"))
    assert {"timestamp", "level", "logger", "module", "line", "message"} <= result.keys()


def test_formatter_message_and_level() -> None:
    result = _format(_make_record("hello world", level=logging.WARNING))
    assert result["message"] == "hello world"
    assert result["level"] == "WARNING"


def test_formatter_control_chars_stripped() -> None:
    assert _format(_make_record("bad\x00msg\x1f"))["message"] == "badmsg"


def test_formatter_output_is_valid_json() -> None:
    assert isinstance(_format(_make_record()), dict)


def test_formatter_context_vars_included_when_set() -> None:
    token_id = request_id_var.set("req-123")
    token_ip = client_ip_var.set("10.0.0.1")
    token_trace = client_trace_id_var.set("trace-abc")
    try:
        result = _format(_make_record())
        assert result["request_id"] == "req-123"
        assert result["client_ip"] == "10.0.0.1"
        assert result["client_trace_id"] == "trace-abc"
    finally:
        request_id_var.reset(token_id)
        client_ip_var.reset(token_ip)
        client_trace_id_var.reset(token_trace)


def test_formatter_context_vars_omitted_when_default() -> None:
    result = _format(_make_record())
    assert "request_id" not in result
    assert "client_ip" not in result
    assert "client_trace_id" not in result


def test_formatter_extra_fields_included() -> None:
    result = _format(
        _make_record(
            event_id="094445",
            method="GET",
            path="/health",
            status_code=200,
            duration_ms=42,
            actor="URA:12345678",
        )
    )
    assert result["event_id"] == "094445"
    assert result["method"] == "GET"
    assert result["path"] == "/health"
    assert result["status_code"] == 200
    assert result["duration_ms"] == 42
    assert result["actor"] == "URA:12345678"


def test_formatter_exception_included_in_non_prod() -> None:
    result = _format(_exc_record())
    assert "exception" in result
    assert "ValueError" in str(result["exception"])


@pytest.mark.parametrize("env", ["proeftuin", "prod", "proeftuin-acc"])
def test_formatter_exception_suppressed_in_prod_envs(env: str) -> None:
    assert "exception" not in _format(_exc_record(), environment=env)


def test_builder_no_stream_paths_returns_no_listener() -> None:
    conf, listener = LogConfigBuilder(environment="test", stream_paths=[]).build()
    assert listener is None
    assert conf["version"] == 1
    assert not conf["disable_existing_loggers"]


def test_builder_console_handler_registered_for_all_loggers() -> None:
    conf, _ = LogConfigBuilder(environment="test", stream_paths=[]).build()
    assert "console" in conf["handlers"]
    for logger in ("app", "app.access"):
        assert "console" in conf["loggers"][logger]["handlers"]
    assert "console" in conf["root"]["handlers"]


def test_builder_queue_handler_added_with_stream_paths(tmp_path: Path) -> None:
    conf, listener = LogConfigBuilder(environment="test", stream_paths=[str(tmp_path / "test.log")]).build()

    assert listener is not None
    assert "queue" in conf["handlers"]
    for logger in ("app", "app.access"):
        assert "queue" in conf["loggers"][logger]["handlers"]
    assert "queue" in conf["root"]["handlers"]

    listener.start()
    listener.stop()


def test_builder_queue_routes_records_to_file(tmp_path: Path) -> None:
    log_file = tmp_path / "out.log"
    conf, listener = LogConfigBuilder(environment="test", stream_paths=[str(log_file)], loglevel="DEBUG").build()

    assert listener is not None
    listener.start()
    log_queue: queue.Queue[logging.LogRecord] = conf["handlers"]["queue"]["queue"]
    log_queue.put_nowait(_make_record("queued message"))
    listener.stop()

    assert "queued message" in log_file.read_text()


def test_builder_stream_handler_types(tmp_path: Path) -> None:
    formatter = JsonFormatter(environment="test")
    syslog_handler = LogConfigBuilder._build_stream_handler("syslog", "/dev/log", "INFO", formatter)
    file_handler = LogConfigBuilder._build_stream_handler("file", str(tmp_path / "f.log"), "INFO", formatter)

    assert isinstance(syslog_handler, logging.handlers.SysLogHandler)
    assert isinstance(file_handler, logging.handlers.RotatingFileHandler)
    file_handler.close()
