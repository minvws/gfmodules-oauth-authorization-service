import logging

from gfmodules.logging import ContextField, DefaultEventCatalogue, LogEvent, LoggingStreams
from gfmodules.logging.context import sanitize_free_text

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM

_Base = DefaultEventCatalogue

CERTIFICATE_ORGANIZATION_IDENTIFIER = ContextField(name="certificate_organization_identifier", header="x-gf-act-sub")
CLIENT_DOMAINS = ContextField(name="client_domains", header="x-gf-act-cn", sanitizer=sanitize_free_text)
CLIENT_ID = ContextField(name="client_id", header=None)
REPRESENTED_ORGANIZATION_IDENTIFIER = ContextField(name="represented_organization_identifier", header=None)

_REQUESTER = (CERTIFICATE_ORGANIZATION_IDENTIFIER, CLIENT_DOMAINS, CLIENT_ID, REPRESENTED_ORGANIZATION_IDENTIFIER)
_REQUESTER_FIELDS = tuple(field.name for field in _REQUESTER)

_TOKEN_ISSUED_FIELDS = (
    CERTIFICATE_ORGANIZATION_IDENTIFIER.name,
    "client_domain",
    CLIENT_ID.name,
    REPRESENTED_ORGANIZATION_IDENTIFIER.name,
    "target_audience",
    "requested_scope",
    "token_lifetime_seconds",
)


class Log(_Base):
    context_fields = _REQUESTER

    SYS_MISSING_CORRELATION_ID = _Base.SYS_MISSING_CORRELATION_ID.with_id("100628")
    SYS_APP_STARTED = _Base.SYS_APP_STARTED.replace(
        event_id="100601",
        fields={_APP: ("version", "config_path", "management_api_mock_enabled")},
    )
    SYS_APP_STOPPED = _Base.SYS_APP_STOPPED.with_id("100602")
    SYS_APP_CRASHED = _Base.SYS_APP_CRASHED.with_id("100602")
    SYS_UNHANDLED_EXCEPTION = _Base.SYS_UNHANDLED_EXCEPTION.with_id("100604")
    ACCESS_REQUEST = _Base.ACCESS_REQUEST.add_fields({_APP: _REQUESTER_FIELDS})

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
            _APP: ("error_reason", *_REQUESTER_FIELDS),
            _SIEM: ("error_reason", *_REQUESTER_FIELDS),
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
