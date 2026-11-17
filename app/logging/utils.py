import logging
from logging import Logger

import gfmodules.logging as gflog

from app.logging.events import Log


def log_invalid_request(logger: logging.Logger, reason: str) -> None:
    gflog.emit(logger, Log.AUTH_INVALID_REQUEST, reason, fields={"error_reason": reason}, stacklevel=2)


def log_token_generation_failed(logger: Logger, error: Exception) -> None:
    gflog.emit(
        logger,
        Log.TOKEN_GENERATION_FAILED,
        "failed to generate tokens during token grant",
        fields={"exception_type": type(error).__name__},
        exc_info=error,
        stacklevel=2,
    )


def log_token_issued(
    logger: Logger,
    *,
    client_domain: str,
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
            "client_domain": client_domain,
            "target_audience": target_audience,
            "requested_scope": scope,
            "token_lifetime_seconds": access_token_lifetime_seconds,
        },
        stacklevel=2,
    )
