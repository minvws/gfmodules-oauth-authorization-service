import logging
from enum import Enum

_LOGGER_ACCESS = "app.access"


class LoggingStreams(Enum):
    PUBLIC_INSPECT = 1
    APP = 2
    SIEM = 3


class DebugFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return getattr(record, "stream", None) is None or record.levelno == logging.DEBUG


class AppFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return LoggingStreams.APP in getattr(record, "stream", [])


class PublicInspectFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return LoggingStreams.PUBLIC_INSPECT in getattr(record, "stream", [])


class SiemFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return LoggingStreams.SIEM in getattr(record, "stream", [])


class AccessFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return record.name == _LOGGER_ACCESS


class StackTraceFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return bool(record.exc_info or record.stack_info)
