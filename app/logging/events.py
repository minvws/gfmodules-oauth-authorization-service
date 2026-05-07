import hashlib
import logging
from dataclasses import dataclass
from typing import Any

from app.logging.filters import LoggingStreams


@dataclass(frozen=True)
class NVIEvent:
    event_id: str
    level: int
    streams: tuple[LoggingStreams, ...]


class Log:
    # System / Health (NVI-SYS / NVI-HEALTH)
    SYS_APP_STARTED = NVIEvent("100601", logging.INFO, (LoggingStreams.APP,))
    SYS_APP_STOPPED = NVIEvent("100602", logging.INFO, (LoggingStreams.APP, LoggingStreams.SIEM))
    SYS_APP_CRASHED = NVIEvent("100602", logging.CRITICAL, (LoggingStreams.APP, LoggingStreams.SIEM))
    SYS_UNHANDLED_EXCEPTION = NVIEvent("100604", logging.ERROR, (LoggingStreams.APP,))
    HEALTH_UNHEALTHY = NVIEvent("100600", logging.ERROR, (LoggingStreams.APP, LoggingStreams.SIEM))
    DB_CONNECTION_FAILURE = NVIEvent("100603", logging.ERROR, (LoggingStreams.APP, LoggingStreams.SIEM))
    DB_SCHEMA_ERROR = NVIEvent("100605", logging.ERROR, (LoggingStreams.APP, LoggingStreams.SIEM))
    TOKEN_ISSUED = NVIEvent("094450", logging.INFO, (LoggingStreams.APP, LoggingStreams.SIEM))

    # @TODO Add these extra events in the logging specs
    ACCESS_REQUEST = NVIEvent("-", logging.INFO, (LoggingStreams.APP,))
    AUTH_CA_NOT_KNOWN = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    FINGERPRINT_MISMATCH = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    AUTH_INVALID_REQUEST = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    URA_NOT_FOUND = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    EXPIRED_REFRESH_TOKEN = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    AUTH_JWT_VERIFICATION_FAILED = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))
    OIN_VALIDATION_FAILED = NVIEvent("-", logging.WARNING, (LoggingStreams.APP, LoggingStreams.SIEM))

    @staticmethod
    def hash_thumbprint(value: str | None) -> str | None:
        if not value:
            return None
        return hashlib.sha256(value.encode("ascii")).hexdigest()[:16]

    @staticmethod
    def event(
        logger: logging.Logger,
        event: NVIEvent,
        message: str,
        *,
        exc_info: Any = None,
        **fields: Any,
    ) -> None:
        extra: dict[str, Any] = {
            "event_id": event.event_id,
            "stream": list(event.streams),
        }
        extra.update(fields)
        logger.log(event.level, message, extra=extra, exc_info=exc_info)
