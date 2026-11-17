import logging

from gfmodules.logging import ContextField, DefaultEventCatalogue, LogEvent, LoggingStreams

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM

_Base = DefaultEventCatalogue

CERTIFICATE_ORGANIZATION_IDENTIFIER = ContextField(name="certificate_organization_identifier", header="x-gf-act-sub")

_TOKEN_ISSUED_FIELDS = (
    CERTIFICATE_ORGANIZATION_IDENTIFIER.name,
    "client_domain",
    "client_id",
    "represented_organization_identifier",
    "target_audience",
    "requested_scope",
    "token_lifetime_seconds",
)


class Log(_Base):
    context_fields = (CERTIFICATE_ORGANIZATION_IDENTIFIER,)

    SYS_MISSING_CORRELATION_ID = _Base.SYS_MISSING_CORRELATION_ID.with_id("100628")
    SYS_APP_STARTED = _Base.SYS_APP_STARTED.replace(
        event_id="100601",
        fields={_APP: ("version", "config_path", "management_api_mock_enabled")},
    )
    SYS_APP_STOPPED = _Base.SYS_APP_STOPPED.with_id("100602")
    SYS_APP_CRASHED = _Base.SYS_APP_CRASHED.with_id("100602")
    SYS_UNHANDLED_EXCEPTION = _Base.SYS_UNHANDLED_EXCEPTION.with_id("100604")

    HEALTH_UNHEALTHY = LogEvent(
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

    AUTH_INVALID_REQUEST = LogEvent(
        "094503",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: ("error_reason",),
            _SIEM: ("error_reason",),
        },
    )
    ORG_IDENTIFIER_VALIDATION_FAILED = LogEvent(
        "094507",
        logging.WARNING,
        (_APP, _SIEM),
        {
            _APP: (CERTIFICATE_ORGANIZATION_IDENTIFIER.name,),
            _SIEM: (CERTIFICATE_ORGANIZATION_IDENTIFIER.name,),
        },
    )
