from typing import Optional

from pydantic import BaseModel


class TokenRequest(BaseModel):
    grant_type: str
    target_audience: Optional[str] = None
    scope: Optional[str] = None
    refresh_token: Optional[str] = None
    client_assertion_type: Optional[str] = None
    client_assertion: Optional[str] = None
    source_id: Optional[str] = None
