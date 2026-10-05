from pydantic import BaseModel


class RegistrationResult(BaseModel):
    allowed_scopes: list[str]
    organization_name: str
    matched_domain: str
