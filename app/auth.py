import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.requests import Request

from app import dependencies
from app.models.ura import UraNumber
from app.services.client_oauth import ClientOAuthService
from app.services.oauth import OAuthError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthContext:
    """
    Authentication context extracted from the bearer token. This can be used in the route handlers
    """

    # List of claims from the token
    claims: Dict[str, Any]
    # OAuth scope
    scope: List[str]
    # URA number of the authenticated user
    ura_number: UraNumber


bearer = HTTPBearer(auto_error=False)


def get_auth_ctx(
    request: Request,
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    client_oauth_service: ClientOAuthService = Depends(dependencies.get_client_oauth_service),
) -> AuthContext:
    if creds is None or creds.scheme.lower() != "bearer":
        logger.error("missing or invalid bearer token")
        raise HTTPException(status_code=401, detail="Missing bearer token")

    try:
        claims = client_oauth_service.verify(request)
    except OAuthError as e:
        logger.error(f"OAuth verification failed: {e.description}")
        raise HTTPException(status_code=e.status_code, detail=e.description) from e

    ctx = AuthContext(
        claims=claims,
        scope=claims["scope"],
        ura_number=UraNumber(claims["sub"]),
    )
    request.state.auth = ctx
    return ctx
