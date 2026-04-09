import logging

from fastapi import Request

from app.logging.filters import LoggingStreams
from app.services.oauth import OAuthService

logger = logging.getLogger(__name__)


def log_token_issued(request: Request, oauth_service: OAuthService, ura_number: str) -> None:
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
