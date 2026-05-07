import logging
from logging import Logger
from typing import Any

from fastapi import Request

from app.logging.events import AUTH_INVALID_REQUEST, TOKEN_ISSUED, log_event
from app.services.oauth import OAuthService


def log_missing_scope(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="scope missing from request")


def log_missing_target_audience(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="target audience missing from request")


def log_target_audience_not_recognized(logger: logging.Logger, target_audience: str) -> None:
    log_invalid_request(logger, reason="target audience not recognized", target_audience=target_audience)


def log_missing_authorized_role(logger: logging.Logger) -> None:
    log_invalid_request(logger, reason="authorized role missing from request")


def log_invalid_scope(logger: logging.Logger, scope: str) -> None:
    log_invalid_request(logger, reason="scope not in allowed scopes", scope=scope)


def log_invalid_request(logger: logging.Logger, reason: str, **kwargs: Any) -> None:
    log_event(logger, AUTH_INVALID_REQUEST, reason, **kwargs)


def log_token_issued(
    logger: Logger,
    request: Request,
    oauth_service: OAuthService,
    *,
    ura_number: str,
    source_identifier: str | None = None,
    client_id: str | None = None,
) -> None:
    log_event(
        logger,
        TOKEN_ISSUED,
        "token issued",
        endpoint=request.url.path,
        method=request.method,
        ura_number=ura_number,
        source_identifier=source_identifier,
        client_id=client_id,
        token_lifetime_seconds=oauth_service.config.access_token_lifetime_seconds,
    )
