from pydantic import BaseModel, ConfigDict, field_serializer

from app.models.oin import OinNumber
from app.models.ura import UraNumber


class TokenResult(BaseModel):
    access_token: str
    refresh_token: str
    scope: str
    ura_number: str


class ExtraClaims(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    oin_number: OinNumber
    ura_number: UraNumber
    source_id: str
    authorized_role: str

    @field_serializer("oin_number")
    def serialize_oin_number(self, value: OinNumber) -> str:
        return str(value)

    @field_serializer("ura_number")
    def serialize_ura_number(self, value: UraNumber) -> str:
        return str(value)


class CertCredentials(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    ura_number: UraNumber
    fingerprint: str
    granted_scope: str
    target_audience: str | None = None
    extra_claims: ExtraClaims | None = None
