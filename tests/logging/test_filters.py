import logging

from app.logging.filters import (
    _LOGGER_ACCESS,
    AccessFilter,
    AppFilter,
    LoggingStreams,
    PublicInspectFilter,
    SiemFilter,
    StackTraceFilter,
)


def _make_record(name: str = "app.test", **extra: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name=name,
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="test",
        args=(),
        exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_app_filter_passes_when_stream_contains_app() -> None:
    record = _make_record(stream=[LoggingStreams.APP])
    assert AppFilter().filter(record) is True


def test_app_filter_blocks_when_stream_absent() -> None:
    assert AppFilter().filter(_make_record()) is False


def test_app_filter_blocks_when_wrong_stream() -> None:
    record = _make_record(stream=[LoggingStreams.SIEM])
    assert AppFilter().filter(record) is False


def test_public_inspect_filter_passes_when_stream_contains_public_inspect() -> None:
    record = _make_record(stream=[LoggingStreams.PUBLIC_INSPECT])
    assert PublicInspectFilter().filter(record) is True


def test_public_inspect_filter_blocks_when_stream_missing() -> None:
    assert PublicInspectFilter().filter(_make_record()) is False


def test_public_inspect_filter_blocks_when_wrong_stream() -> None:
    record = _make_record(stream=[LoggingStreams.SIEM])
    assert PublicInspectFilter().filter(record) is False


def test_siem_filter_passes_when_stream_contains_siem() -> None:
    record = _make_record(stream=[LoggingStreams.SIEM])
    assert SiemFilter().filter(record) is True


def test_siem_filter_blocks_when_stream_missing() -> None:
    assert SiemFilter().filter(_make_record()) is False


def test_siem_filter_blocks_when_wrong_stream() -> None:
    record = _make_record(stream=[LoggingStreams.PUBLIC_INSPECT])
    assert SiemFilter().filter(record) is False


def test_access_filter_passes_for_access_logger() -> None:
    record = _make_record(name=_LOGGER_ACCESS)
    assert AccessFilter().filter(record) is True


def test_access_filter_blocks_for_other_loggers() -> None:
    assert AccessFilter().filter(_make_record(name="app.other")) is False


def test_stacktrace_filter_passes_when_exc_info_present() -> None:
    import sys

    try:
        raise ValueError("boom")
    except ValueError:
        exc_info = sys.exc_info()

    record = _make_record()
    record.exc_info = exc_info
    assert StackTraceFilter().filter(record) is True


def test_stacktrace_filter_passes_when_stack_info_present() -> None:
    record = _make_record()
    record.stack_info = "some stack"
    assert StackTraceFilter().filter(record) is True


def test_stacktrace_filter_blocks_when_no_trace() -> None:
    assert StackTraceFilter().filter(_make_record()) is False
