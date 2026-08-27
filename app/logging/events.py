import hashlib
import logging

from gfmodules.logging import DefaultEventCatalogue, LogEvent, LoggingStreams

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM

_Base = DefaultEventCatalogue


class Log(_Base):
    SYS_MISSING_CORRELATION_ID = _Base.SYS_MISSING_CORRELATION_ID.with_id("100606")  # NVI-SYS-006
    SYS_APP_STARTED = _Base.SYS_APP_STARTED.replace(  # NVI-SYS-001
        event_id="100601",
        fields={_APP: ("version", "config_path", "management_api_mock_enabled")},
    )
    SYS_APP_STOPPED = _Base.SYS_APP_STOPPED.with_id("100602")  # NVI-SYS-002
    SYS_APP_CRASHED = _Base.SYS_APP_CRASHED.with_id("100602")  # NVI-SYS-002
    SYS_UNHANDLED_EXCEPTION = _Base.SYS_UNHANDLED_EXCEPTION.with_id("100604")  # NVI-SYS-004
    ACCESS_REQUEST = _Base.ACCESS_REQUEST.with_id("094500")  # NVI-AUTH-101

    HEALTH_UNHEALTHY = LogEvent(  # NVI-HEALTH-001
        "100600",
        logging.ERROR,
        (_APP, _SIEM),
        {_APP: ("component", "status", "error_detail"), _SIEM: ("component", "status")},
    )
    TOKEN_ISSUED = LogEvent("094450", logging.INFO, (_APP, _SIEM))

    # Authentication / Authorization (NVI-AUTH)
    AUTH_CA_NOT_KNOWN = LogEvent(  # NVI-AUTH-102
        "094501",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("cert_issuer_dn", "cert_subject_dn", "endpoint"),
            _SIEM: ("cert_issuer_dn", "endpoint"),
        },
    )
    FINGERPRINT_MISMATCH = LogEvent(  # NVI-AUTH-103
        "094502",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("cert_thumbprint_presented", "endpoint"),
            _SIEM: ("cert_thumbprint_presented", "endpoint"),
        },
    )
    AUTH_INVALID_REQUEST = LogEvent(  # NVI-AUTH-104
        "094503",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("error_reason", "ura_number", "endpoint", "method"),
            _SIEM: ("error_reason", "endpoint"),
        },
    )
    URA_NOT_FOUND = LogEvent(  # NVI-AUTH-105
        "094504",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("ura_number", "endpoint"),
            _SIEM: ("ura_number",),
        },
    )
    OIN_VALIDATION_FAILED = LogEvent(  # NVI-AUTH-108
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
