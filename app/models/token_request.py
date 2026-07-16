import logging
from typing import Any, Dict, List, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, computed_field, model_validator
from pydantic.functional_validators import ModelWrapValidatorHandler
from pydantic_core import InitErrorDetails

from app.config import get_config
from app.oauth_exceptions import OAuthInvalidRequestError

CLIENT_CREDENTIALS = "client_credentials"


logger = logging.getLogger(__name__)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    __pydantic_extra__: Dict[str, str] = Field(init=False)

    grant_type: str
    target_audience: str
    scope: str

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sanitized_scopes(self) -> List[str]:
        stripped_scopes = self.scope.lstrip().rstrip()
        return [x.strip() for x in stripped_scopes.split(" ")]

    @model_validator(mode="wrap")
    @classmethod
    def validation_wrap(cls, data: Any, handler: ModelWrapValidatorHandler[Self]) -> "TokenRequest":
        try:
            model = handler(data)
            errors: List[InitErrorDetails] = []

            token_request_additional_keys = get_config().oauth.token_request_additional_context_keys
            model_extra = model.model_extra if model.model_extra else {}

            for mek in model_extra.keys():
                if mek not in token_request_additional_keys:
                    errors.append(
                        InitErrorDetails(
                            input=model_extra[mek],
                            ctx={"error": ValueError(f"{mek} not allowed")},
                            loc=(mek,),
                            type="value_error",
                        )
                    )

            for trak in token_request_additional_keys:
                if trak not in model_extra.keys():
                    errors.append(
                        InitErrorDetails(
                            input="", ctx={"error": ValueError(f"{trak} required")}, loc=(trak,), type="value_error"
                        )
                    )
            if errors:
                raise ValidationError.from_exception_data(title=cls.__name__, line_errors=errors)
            return model
        except ValidationError as e:
            raise OAuthInvalidRequestError(
                description=", ".join([f"{error['msg']}: {error['type']} {error['loc'][0]}" for error in e.errors()])
            )
