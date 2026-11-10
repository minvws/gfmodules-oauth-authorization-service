import logging
from logging import Logger

import gfmodules.logging as gflog

from app.logging.events import Log


def log_missing_scope(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="scope missing from request", stacklevel=2)


def log_missing_target_audience(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="target audience missing from request", stacklevel=2)


def log_target_audience_not_recognized(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="target audience not recognized", stacklevel=2)


def log_missing_authorized_role(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="authorized role missing from request", stacklevel=2)


def log_invalid_scope(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="scope not in allowed scopes", stacklevel=2)


def log_invalid_request(logger: logging.Logger, reason: str, *, stacklevel: int = 1) -> None:
    gflog.emit(logger, Log.AUTH_INVALID_REQUEST, reason, fields={"error_reason": reason}, stacklevel=stacklevel + 1)


def log_token_issued(
    logger: Logger,
    *,
    certificate_organization_identifier: str,
    client_domain: str,
    client_id: str,
    represented_organization_identifier: str,
    target_audience: str,
    scope: str,
    access_token_lifetime_seconds: int,
) -> None:
    # endpoint and method are attached automatically from the request context.
    gflog.emit(
        logger,
        Log.TOKEN_ISSUED,
        "token issued",
        fields={
            "certificate_organization_identifier": certificate_organization_identifier,
            "client_domain": client_domain,
            "client_id": client_id,
            "represented_organization_identifier": represented_organization_identifier,
            "target_audience": target_audience,
            "requested_scope": scope,
            "token_lifetime_seconds": access_token_lifetime_seconds,
        },
        stacklevel=2,
    )
