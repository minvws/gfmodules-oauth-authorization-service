from collections.abc import Generator
from typing import Any

import pytest

from app.config import ConfigOAuth, reset_config, set_config
from app.models.token_request import TokenRequest
from app.oauth_exceptions import OAuthInvalidRequestError
from tests.test_config import get_test_config

VALID_REQUEST: dict[str, Any] = {
    "grant_type": "client_credentials",
    "target_audience": "prs",
    "scope": "prs:read",
    "organization_external_id": "90000106",
    "client_id": "11111111-1111-1111-1111-111111111111",
}


@pytest.fixture(autouse=True)
def config_with_org_oin_context_key() -> Generator[None, None, None]:
    config = get_test_config()
    config.oauth = ConfigOAuth(token_request_additional_context_keys=["org_oin"])
    set_config(config)
    yield
    reset_config()


def test_valid_request_without_extra_keys() -> None:
    request = TokenRequest.model_validate(VALID_REQUEST)

    assert request.model_extra == {}


def test_configured_additional_context_key_is_accepted() -> None:
    request = TokenRequest.model_validate({**VALID_REQUEST, "org_oin": "00000001000000010000"})

    assert request.model_extra == {"org_oin": "00000001000000010000"}


def test_configured_additional_context_key_is_in_json_schema() -> None:
    schema = TokenRequest.model_json_schema()

    assert schema["properties"]["org_oin"] == {"type": "string"}
    assert "org_oin" not in schema["required"]


@pytest.mark.parametrize(
    "extra_key",
    [
        "sub",
        "aud",
        "exp",
        "act",
        "iss",
        "certificate_organization_identifier",
        "certificate_domains",
        "organization_name",
        "is_admin",
    ],
)
def test_unknown_extra_key_is_rejected(extra_key: str) -> None:
    with pytest.raises(OAuthInvalidRequestError) as exc_info:
        TokenRequest.model_validate({**VALID_REQUEST, extra_key: "injected"})

    assert exc_info.value.code == "invalid_request"
    assert f"{extra_key} not allowed" in exc_info.value.description


def test_all_unknown_extra_keys_are_reported() -> None:
    with pytest.raises(OAuthInvalidRequestError) as exc_info:
        TokenRequest.model_validate({**VALID_REQUEST, "sub": "a", "aud": "b", "org_oin": "ok"})

    assert "sub not allowed" in exc_info.value.description
    assert "aud not allowed" in exc_info.value.description
    assert "org_oin" not in exc_info.value.description
