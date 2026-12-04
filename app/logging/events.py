import logging
import re

from gfmodules.logging import ContextField, DefaultEventCatalogue, LogEvent, LoggingStreams
from gfmodules.logging.context import UNSET, sanitize_free_text

_APP = LoggingStreams.APP
_SIEM = LoggingStreams.SIEM

_Base = DefaultEventCatalogue

_SAFE_EXTERNAL_ID = re.compile(r"[^a-zA-Z0-9\-_:]")
_MAX_EXTERNAL_ID_LENGTH = 64


def sanitize_external_id(value: str) -> str:
    """
    Like the default header sanitizer, but keeps the `:` that separates the type of an external id (oin:<OIN>).
    """
    return _SAFE_EXTERNAL_ID.sub("", value)[:_MAX_EXTERNAL_ID_LENGTH] or UNSET


CERTIFICATE_ORGANIZATION_IDENTIFIER = ContextField(
    name="certificate_organization_identifier",
    header="x-gf-act-sub",
    sanitizer=sanitize_external_id,
    always_keep=True,
)
CLIENT_DOMAINS = ContextField(
    name="client_domains", header="x-gf-act-cn", sanitizer=sanitize_free_text, always_keep=True
)
CLIENT_ID = ContextField(name="client_id", header=None, always_keep=True)
REPRESENTED_ORGANIZATION_IDENTIFIER = ContextField(
    name="represented_organization_identifier", header=None, always_keep=True
)

_TOKEN_ISSUED_FIELDS = (
    "client_domain",
    "target_audience",
    "requested_scope",
    "token_lifetime_seconds",
)


class Log(_Base):
    context_fields = (
        CERTIFICATE_ORGANIZATION_IDENTIFIER,
        CLIENT_DOMAINS,
        CLIENT_ID,
        REPRESENTED_ORGANIZATION_IDENTIFIER,
    )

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
    TOKEN_GENERATION_FAILED = LogEvent(
        "094451",
        logging.ERROR,
        (_APP, _SIEM),
        {_APP: ("exception_type",), _SIEM: ("exception_type",)},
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
        {_APP: (), _SIEM: ()},
    )
