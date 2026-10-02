from typing import List

from pydantic import BaseModel


class RegistrationResult(BaseModel):
    allowed_scopes: List[str]
    organization_name: str
    matched_domain: str
