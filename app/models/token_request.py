from typing import Literal

from pydantic import BaseModel

CLIENT_CREDENTIALS = "client_credentials"


class TokenRequest(BaseModel):
    grant_type: Literal[CLIENT_CREDENTIALS]  # type: ignore[valid-type]
    target_audience: str | None = None
    scope: str | None = None
    client_assertion_type: str | None = None
    client_assertion: str | None = None
    source_id: str | None = None
    authorized_role: str | None = None
