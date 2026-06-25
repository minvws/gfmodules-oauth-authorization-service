from typing import Any, List

from pydantic import BaseModel, field_validator


class ResponseBase(BaseModel):
    scopes: List[str]

    @field_validator("scopes", mode="before")
    @classmethod
    def validate_scopes(cls, value: Any) -> List[str]:
        if isinstance(value, str):
            splitted_values = value.split(" ")
            return [v.strip() for v in splitted_values]

        if isinstance(value, list):
            for v in value:
                if not isinstance(v, str):
                    raise ValueError("Only `str` or instance of `str` allowed for scopes")

            return value

        raise ValueError("Only `str` or instance of `str` allowed for scopes")

    def valid_target(self, target: List[str]) -> bool:
        return set(target).issubset(set(self.scopes))


class NviResponse(ResponseBase):
    source_id: str
    organization_name: str


class PrsResponse(ResponseBase):
    pass
