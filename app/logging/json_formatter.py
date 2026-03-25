import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from app.logging.context import client_trace_id_var, ip_var, request_id_var

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_EXTRA_MESSAGE_KEYS = (
    "client_id",
    "error_reason",
    "token_present",
    "endpoint",
    "jwt_ura",
    "cert_thumbprint_jwt",
    "cert_thumbprint_presented",
    "resource_ura",
    "resource_id",
    "ura_number",
    "cert_thumbprint_hash",
    "scope",
    "kvk",
    "source_identifier",
    "token_lifetime_seconds",
    "limit_type",
    "retry_after_seconds",
)


def _sanitize_message(value: str) -> str:
    return _CONTROL_CHARS.sub("", value)


class JsonFormatter(logging.Formatter):
    def __init__(self, include_traces: bool = True, accept_all_keys: bool = False) -> None:
        super().__init__()
        self.include_traces = include_traces
        self.accept_all_keys = accept_all_keys

    def format(self, record: logging.LogRecord) -> str:
        message: dict[str, Any] = {}

        # Access log fields
        for key in ("method", "path", "status_code", "duration_ms"):
            if hasattr(record, key):
                message[key] = getattr(record, key)

        if record.exc_info and self.include_traces:
            message["exception"] = self.formatException(record.exc_info)
        if record.stack_info and self.include_traces:
            message["stack_info"] = self.formatStack(record.stack_info)

        for key, var in (
            ("request_id", request_id_var),
            ("ip", ip_var),
            ("client_trace_id", client_trace_id_var),
        ):
            if (value := var.get()) != "-":
                message[key] = value

        for key in _EXTRA_MESSAGE_KEYS:
            if hasattr(record, key):
                message[key] = getattr(record, key)

        if self.accept_all_keys:
            for key in record.__dict__:
                message[key] = getattr(record, key)
        else:
            for key in _EXTRA_MESSAGE_KEYS:
                if hasattr(record, key):
                    message[key] = getattr(record, key)

        # Fill mandatory log fields
        log_record: dict[str, Any] = {
            "event_id": getattr(record, "event_id", None),
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "event_description": _sanitize_message(record.getMessage()),
            "source": f"{record.module}:{record.lineno}",
        }
        log_record["message"] = message

        return json.dumps(log_record)
