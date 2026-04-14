from typing import Optional

from pydantic import BaseModel


class TokenRequest(BaseModel):
    grant_type: str
    target_audience: str | None = None
    scope: str | None = None
    refresh_token: str | None = None
    client_assertion_type: str | None = None
    client_assertion: str | None = None
    source_id: str | None = None
