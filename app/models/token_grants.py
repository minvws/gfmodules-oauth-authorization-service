from typing import Any

from pydantic import BaseModel, ConfigDict, field_serializer, field_validator

from app.models.oin import Oin
from app.models.ura import UraNumber


class TokenResult(BaseModel):
    access_token: str
    refresh_token: str
    scope: str
    ura_number: str


class ExtraClaims(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    oin: Oin | None = None
    source_id: str | None = None
    authorized_role: str | None = None

    @field_validator("oin", mode="before")
    @classmethod
    def parse_oin(cls, v: Any) -> Oin | None:
        if v is None or isinstance(v, Oin):
            return v
        return Oin(v)

    @field_serializer("oin", when_used="unless-none")
    def serialize_oin(self, value: Oin) -> str:
        return str(value)


class CertCredentials(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    ura_number: UraNumber
    fingerprint: str
    granted_scope: str
    target_audience: str | None = None
    extra_claims: ExtraClaims | None = None
