from typing import List

from pydantic import BaseModel, Field


class RegistrationResult(BaseModel):
    allowed_scopes: List[str]
    organization_name: str
    source_id: str | None = Field(default=None)
