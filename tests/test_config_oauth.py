import pytest
from pydantic import ValidationError

from app.config import RESERVED_TOKEN_REQUEST_CONTEXT_KEYS, ConfigLogging, ConfigOAuth, config_path, read_ini_file
from app.models.external_id import IdentifierType


def test_additional_context_keys_parsed_from_space_separated_string() -> None:
    config = ConfigOAuth(token_request_additional_context_keys="org_oin other")  # type: ignore[arg-type]

    assert config.token_request_additional_context_keys == ["org_oin", "other"]


@pytest.mark.parametrize("reserved_key", sorted(RESERVED_TOKEN_REQUEST_CONTEXT_KEYS))
def test_reserved_additional_context_key_is_rejected(reserved_key: str) -> None:
    with pytest.raises(ValidationError, match="reserved keys"):
        ConfigOAuth(token_request_additional_context_keys=["org_oin", reserved_key])


def test_the_example_config_reads_the_logging_streams() -> None:
    logging = ConfigLogging.model_validate(read_ini_file("app.conf.example")["logging"])

    assert logging.syslog_streams == ["app", "siem", "public_inspect"]
    assert logging.console_streams == ["debug"]


@pytest.mark.parametrize(
    ("environment_value", "expected"), [(None, "app.conf"), ("", "app.conf"), ("custom.conf", "custom.conf")]
)
def test_the_config_path_falls_back_to_app_conf(
    monkeypatch: pytest.MonkeyPatch, environment_value: str | None, expected: str
) -> None:
    if environment_value is None:
        monkeypatch.delenv("FASTAPI_CONFIG_PATH", raising=False)
    else:
        monkeypatch.setenv("FASTAPI_CONFIG_PATH", environment_value)

    assert config_path() == expected


def test_default_external_id_type_is_oin() -> None:
    assert ConfigOAuth().default_external_id_type == IdentifierType.OIN


def test_default_external_id_type_is_read_from_the_example_config() -> None:
    oauth = ConfigOAuth.model_validate(read_ini_file("app.conf.example")["oauth"])

    assert oauth.default_external_id_type == IdentifierType.OIN


@pytest.mark.parametrize("value", ["ura", "kvk", "oin"])
def test_default_external_id_type_accepts_each_type(value: str) -> None:
    assert ConfigOAuth(default_external_id_type=value).default_external_id_type == value  # type: ignore[arg-type]


def test_default_external_id_type_rejects_unknown_types() -> None:
    with pytest.raises(ValidationError):
        ConfigOAuth(default_external_id_type="abc")  # type: ignore[arg-type]
