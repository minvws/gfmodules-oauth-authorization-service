from typing import Any

from pydantic import BaseModel, ConfigDict, field_serializer, field_validator

from app.models.oin import OinNumber
from app.models.ura import UraNumber


class TokenResult(BaseModel):
    access_token: str
    refresh_token: str
    scope: str
    ura_number: str


class ExtraClaims(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    oin_number: OinNumber | None = None
    source_id: str | None = None
    authorized_role: str | None = None

    @field_validator("oin_number", mode="before")
    @classmethod
    def parse_oin_number(cls, v: Any) -> OinNumber | None:
        if v is None or isinstance(v, OinNumber):
            return v
        return OinNumber(v)

    @field_serializer("oin_number", when_used="unless-none")
    def serialize_oin_number(self, value: OinNumber) -> str:
        return str(value)


class CertCredentials(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    ura_number: UraNumber
    fingerprint: str
    granted_scope: str
    target_audience: str | None = None
    extra_claims: ExtraClaims | None = None
