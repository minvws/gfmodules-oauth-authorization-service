from typing import Annotated, Any, Self

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.external_id import ExternalId, IdentifierType


class AuthHeaders(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    certificate_organization_identifier: Annotated[ExternalId, Field(alias="x-gf-act-sub")]
    client_domains: Annotated[list[str], Field(alias="x-gf-act-cn")]

    # Kong passes a bare OIN until it sends external ids (gfmodules-coordination-private#1199)
    @field_validator("certificate_organization_identifier", mode="before")
    @classmethod
    def _default_to_oin(cls, value: Any) -> Any:
        if isinstance(value, str) and ":" not in value:
            return f"{IdentifierType.OIN}:{value}"
        return value

    @field_validator("client_domains", mode="before")
    @classmethod
    def _split_domains(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.split(",")
        return value

    @classmethod
    def header_names(cls) -> dict[str, str]:
        return {name: field.alias or name for name, field in cls.model_fields.items()}

    @classmethod
    def from_request(cls, req: Request) -> Self:
        return cls.model_validate({name: req.headers.get(header) for name, header in cls.header_names().items()})
