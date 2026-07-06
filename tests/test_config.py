import pytest
from pydantic import ValidationError

from app.config import (
    Config,
    ConfigApp,
    ConfigJwks,
    ConfigLogging,
    ConfigManagementApi,
    ConfigOAuth,
    ConfigStats,
    ConfigTelemetry,
    ConfigUvicorn,
    LogLevel,
)


def get_test_config() -> Config:
    return Config(
        app=ConfigApp(
            loglevel=LogLevel.debug,
        ),
        logging=ConfigLogging(debug_logs_in_console=True),
        telemetry=ConfigTelemetry(
            enabled=False,
            endpoint=None,
            service_name=None,
            tracer_name=None,
        ),
        stats=ConfigStats(enabled=False, host=None, port=None, module_name=None),
        management_api=ConfigManagementApi(),
        oauth=ConfigOAuth(
            x5c_ca_certs="/test/secrets/ca.crt",
            access_token_lifetime_seconds=30,
            oin_ca_cert="/test/secrets/oin_ca.crt",
            allowed_audiences=["audience1", "audience2"],
        ),
        jwks=ConfigJwks(
            cert_dir="/test/secrets/jwks",
            kid_list="testkey1,testkey2",
            active_kid="testkey1",
        ),
        uvicorn=ConfigUvicorn(
            docs_url="/docs",
            redoc_url="/redoc",
            swagger_enabled=True,
            ssl_base_dir="/ssl",
            ssl_cert_file="/file.cert",
            ssl_key_file="/file.key",
        ),
    )


def test_oauth_allowed_audiences_cannot_be_empty() -> None:
    with pytest.raises(ValidationError):
        ConfigOAuth(oin_ca_cert="/test/secrets/oin_ca.crt", allowed_audiences=[])


def test_oauth_allowed_audiences_is_required() -> None:
    with pytest.raises(ValidationError):
        ConfigOAuth.model_validate({"oin_ca_cert": "/test/secrets/oin_ca.crt"})


def test_oauth_allowed_audiences_rejects_empty_string() -> None:
    with pytest.raises(ValidationError):
        ConfigOAuth.model_validate({"oin_ca_cert": "/test/secrets/oin_ca.crt", "allowed_audiences": ""})


def test_oauth_allowed_audiences_parses_space_separated_string() -> None:
    config = ConfigOAuth.model_validate(
        {
            "oin_ca_cert": "/test/secrets/oin_ca.crt",
            "allowed_audiences": "audience1 audience2",
        }
    )
    assert config.allowed_audiences == ["audience1", "audience2"]
