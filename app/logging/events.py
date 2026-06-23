import hashlib
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from app.logging.filters import LoggingStreams

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM


@dataclass(frozen=True)
class NVIEvent:
    event_id: str
    level: int
    streams: tuple[LoggingStreams, ...]
    # Per-stream allow-list of field names. APP == "stroom 2", SIEM == "stroom 3".
    # When empty, no per-field routing is applied and every field is sent to all
    # streams in ``streams`` (used by the System / Health events).
    fields: Mapping[LoggingStreams, tuple[str, ...]] = field(default_factory=dict)


class Log:
    # System / Health (NVI-SYS / NVI-HEALTH)
    SYS_APP_STARTED = NVIEvent("100601", logging.INFO, (_APP,))
    SYS_APP_STOPPED = NVIEvent("100602", logging.INFO, (_APP, _SIEM))
    SYS_APP_CRASHED = NVIEvent("100602", logging.CRITICAL, (_APP, _SIEM))
    SYS_UNHANDLED_EXCEPTION = NVIEvent("100604", logging.ERROR, (_APP,))
    HEALTH_UNHEALTHY = NVIEvent("100600", logging.ERROR, (_APP, _SIEM))
    TOKEN_ISSUED = NVIEvent("094450", logging.INFO, (_APP, _SIEM))

    # Authentication / Authorization (NVI-AUTH)
    # See https://github.com/minvws/gfmodules-coordination-private/issues/995
    # The ``fields`` map mirrors the "Stroom 2" / "Stroom 3" columns of the spec.
    ACCESS_REQUEST = NVIEvent(  # NVI-AUTH-101
        "094500",
        logging.INFO,
        (_APP,),
        {_APP: ("endpoint", "method")},
    )
    AUTH_CA_NOT_KNOWN = NVIEvent(  # NVI-AUTH-102
        "094501",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("cert_issuer_dn", "cert_subject_dn", "endpoint"),
            _SIEM: ("cert_issuer_dn", "endpoint"),
        },
    )
    FINGERPRINT_MISMATCH = NVIEvent(  # NVI-AUTH-103
        "094502",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("cert_thumbprint_presented", "endpoint"),
            _SIEM: ("cert_thumbprint_presented", "endpoint"),
        },
    )
    AUTH_INVALID_REQUEST = NVIEvent(  # NVI-AUTH-104
        "094503",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("error_reason", "ura_number", "endpoint", "method"),
            _SIEM: ("error_reason", "endpoint"),
        },
    )
    URA_NOT_FOUND = NVIEvent(  # NVI-AUTH-105
        "094504",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("ura_number", "endpoint"),
            _SIEM: ("ura_number",),
        },
    )
    EXPIRED_REFRESH_TOKEN = NVIEvent(  # NVI-AUTH-106
        "094505",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("ura_number", "token_expiry", "endpoint"),
            _SIEM: ("ura_number", "endpoint"),
        },
    )
    AUTH_JWT_VERIFICATION_FAILED = NVIEvent(  # NVI-AUTH-107
        "094506",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("failure_reason", "endpoint", "method"),
            _SIEM: ("failure_reason", "endpoint"),
        },
    )
    OIN_VALIDATION_FAILED = NVIEvent(  # NVI-AUTH-108
        "094507",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("ura_number", "oin_value_presented", "endpoint"),
            _SIEM: ("ura_number", "oin_value_presented"),
        },
    )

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
        if event.fields:
            extra["field_streams"] = event.fields
        extra.update(fields)
        logger.log(event.level, message, extra=extra, exc_info=exc_info)
