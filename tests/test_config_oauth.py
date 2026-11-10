import pytest
from pydantic import ValidationError

from app.config import RESERVED_TOKEN_REQUEST_CONTEXT_KEYS, ConfigLogging, ConfigOAuth, read_ini_file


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
