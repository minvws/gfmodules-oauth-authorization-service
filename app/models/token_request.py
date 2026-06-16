from typing import List

from pydantic import BaseModel, computed_field

CLIENT_CREDENTIALS = "client_credentials"


class TokenRequest(BaseModel):
    grant_type: str
    target_audience: str | None = None
    scope: str | None = None
    client_assertion_type: str | None = None
    client_assertion: str | None = None
    source_id: str | None = None
    org_oin: str | None = None
    org_ura: str | None = None

    @computed_field  # type: ignore
    @property
    def sanitized_scopes(self) -> List[str] | None:
        if self.scope is None:
            return None
        stripped_scopes = self.scope.lstrip().rstrip()
        return [x.strip() for x in stripped_scopes.split(" ")]
