from logging import Logger

from fastapi import Request

from app.logging.filters import LoggingStreams
from app.services.oauth import OAuthService


def log_token_issued(logger: Logger, request: Request, oauth_service: OAuthService, ura_number: str) -> None:
    logger.info(
        "token issued",
        extra={
            "event_id": "094450",
            "stream": [LoggingStreams.APP, LoggingStreams.SIEM],
            "endpoint": request.url.path,
            "method": request.method,
            "ura_number": ura_number,
            "token_lifetime_seconds": oauth_service.config.access_token_lifetime_seconds,
        },
    )
