from typing import Annotated, Any, Self

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.oin import Oin


class AuthHeaders(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    certificate_organization_identifier: Annotated[Oin, Field(alias="x-gf-act-sub")]
    client_domains: Annotated[list[str], Field(alias="x-gf-act-cn")]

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
