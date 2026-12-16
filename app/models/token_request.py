import logging
from typing import Any, Self, cast
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    computed_field,
    model_validator,
)
from pydantic.config import JsonDict
from pydantic.functional_validators import ModelWrapValidatorHandler
from pydantic_core import InitErrorDetails

from app.config import get_config
from app.oauth_exceptions import OAuthInvalidRequestError

CLIENT_CREDENTIALS = "client_credentials"


logger = logging.getLogger(__name__)


def _add_additional_context_keys(schema: JsonDict) -> None:
    properties = cast(JsonDict, schema["properties"])
    for key in get_config().oauth.token_request_additional_context_keys:
        properties[key] = {"type": "string"}


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="allow", json_schema_extra=_add_additional_context_keys)
    __pydantic_extra__: dict[str, str] = Field(init=False)

    grant_type: str
    target_audience: str
    scope: str
    organization_external_id: str
    client_id: UUID

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sanitized_scopes(self) -> list[str]:
        stripped_scopes = self.scope.lstrip().rstrip()
        return [x.strip() for x in stripped_scopes.split(" ")]

    @model_validator(mode="wrap")
    @classmethod
    def validation_wrap(cls, data: Any, handler: ModelWrapValidatorHandler[Self]) -> "TokenRequest":
        try:
            model = handler(data)
            errors: list[InitErrorDetails] = []

            token_request_additional_keys = get_config().oauth.token_request_additional_context_keys
            model_extra = model.model_extra if model.model_extra else {}

            for mek in model_extra:
                if mek not in token_request_additional_keys:
                    errors.append(
                        InitErrorDetails(
                            input=model_extra[mek],
                            ctx={"error": ValueError(f"{mek} not allowed")},
                            loc=(mek,),
                            type="value_error",
                        )
                    )
            if errors:
                raise ValidationError.from_exception_data(title=cls.__name__, line_errors=errors)
            return model
        except ValidationError as e:
            raise OAuthInvalidRequestError(
                description=", ".join([f"{error['msg']}: {error['type']} {error['loc'][0]}" for error in e.errors()])
            )
