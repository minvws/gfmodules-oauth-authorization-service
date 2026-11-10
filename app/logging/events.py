import logging

from gfmodules.logging import DefaultEventCatalogue, LogEvent, LoggingStreams

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM

_Base = DefaultEventCatalogue

_TOKEN_ISSUED_FIELDS = (
    "oin",
    "client_domain",
    "client_id",
    "organization_external_id",
    "target_audience",
    "requested_scope",
    "token_lifetime_seconds",
)


class Log(_Base):
    SYS_MISSING_CORRELATION_ID = _Base.SYS_MISSING_CORRELATION_ID.with_id("100606")  # NVI-SYS-006
    SYS_APP_STARTED = _Base.SYS_APP_STARTED.replace(  # NVI-SYS-001
        event_id="100601",
        fields={_APP: ("version", "config_path", "management_api_mock_enabled")},
    )
    SYS_APP_STOPPED = _Base.SYS_APP_STOPPED.with_id("100602")  # NVI-SYS-002
    SYS_APP_CRASHED = _Base.SYS_APP_CRASHED.with_id("100602")  # NVI-SYS-002
    SYS_UNHANDLED_EXCEPTION = _Base.SYS_UNHANDLED_EXCEPTION.with_id("100604")  # NVI-SYS-004

    HEALTH_UNHEALTHY = LogEvent(  # NVI-HEALTH-001
        "100600",
        logging.ERROR,
        (_APP, _SIEM),
        {_APP: ("component", "status", "error_detail"), _SIEM: ("component", "status")},
    )
    TOKEN_ISSUED = LogEvent(
        "094450",
        logging.INFO,
        (_APP, _SIEM),
        {_APP: _TOKEN_ISSUED_FIELDS, _SIEM: _TOKEN_ISSUED_FIELDS},
    )

    # Authentication / Authorization (NVI-AUTH)
    AUTH_INVALID_REQUEST = LogEvent(  # NVI-AUTH-104
        "094503",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("error_reason", "ura_number"),
            _SIEM: ("error_reason",),
        },
    )
    OIN_VALIDATION_FAILED = LogEvent(  # NVI-AUTH-108
        "094507",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("ura_number", "oin_value_presented"),
            _SIEM: ("ura_number", "oin_value_presented"),
        },
    )
