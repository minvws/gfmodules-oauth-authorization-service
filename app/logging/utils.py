import logging
from logging import Logger
from typing import Any

import gfmodules.logging as gflog

from app.logging.events import Log


def log_missing_scope(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="scope missing from request", stacklevel=2)


def log_missing_target_audience(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="target audience missing from request", stacklevel=2)


def log_target_audience_not_recognized(logger: logging.Logger, target_audience: str) -> None:
    log_invalid_request(logger, reason="target audience not recognized", stacklevel=2, target_audience=target_audience)


def log_missing_authorized_role(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="authorized role missing from request", stacklevel=2)


def log_invalid_scope(logger: logging.Logger, scope: str) -> None:
    log_invalid_request(logger, reason="scope not in allowed scopes", stacklevel=2, scope=scope)


def log_invalid_request(logger: logging.Logger, reason: str, *, stacklevel: int = 1, **kwargs: Any) -> None:
    # ``error_reason`` is the spec field name (NVI-AUTH-104); endpoint/method come
    # from the request context. Any extra kwargs are kept for the console/debug
    # view but are not part of the stream allow-list.
    gflog.emit(
        logger, Log.AUTH_INVALID_REQUEST, reason, fields={"error_reason": reason, **kwargs}, stacklevel=stacklevel + 1
    )


def log_token_issued(
    logger: Logger,
    access_token_lifetime_seconds: int,
    *,
    ura_number: str | None = None,
    source_identifier: str | None = None,
    client_id: str | None = None,
    oin: str | None = None,
) -> None:
    # endpoint and method are attached automatically from the request context.
    gflog.emit(
        logger,
        Log.TOKEN_ISSUED,
        "token issued",
        fields={
            "ura_number": ura_number,
            "source_identifier": source_identifier,
            "client_id": client_id,
            "oin": oin,
            "token_lifetime_seconds": access_token_lifetime_seconds,
        },
        stacklevel=2,
    )
