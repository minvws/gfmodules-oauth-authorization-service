from enum import Enum

from pydantic import BaseModel


class GrantType(Enum):
    CLIENT_CREDENTIALS = "client_credentials"
    REFRESH_TOKEN = "refresh_token"


class TokenRequest(BaseModel):
    grant_type: GrantType
    target_audience: str | None = None
    scope: str | None = None
    refresh_token: str | None = None
    client_assertion_type: str | None = None
    client_assertion: str | None = None
    source_id: str | None = None
    authorized_role: str | None = None
