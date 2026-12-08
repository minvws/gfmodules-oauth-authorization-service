import configparser
import logging
import os
from enum import Enum
from typing import Any, Self

from gfmodules.logging import ConfigLogging as GFConfigLogging
from gfmodules.logging.ini import split_comma_separated
from pydantic import BaseModel, Field, field_validator, model_validator

from app.models.external_id import IdentifierType

logger = logging.getLogger(__name__)


_PATH = "app.conf"
_ENVIRONMENT_CONFIG_PATH_NAME = "FASTAPI_CONFIG_PATH"
_CONFIG = None

# Keys that additional token request context may never use. They are either fields of the
# management-api lookup body (derived from the verified client certificate) or claims the
# authorization server is authoritative for in the issued access token.
RESERVED_TOKEN_REQUEST_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        # management-api request body
        "certificate_organization_identifier",
        "certificate_domains",
        "organization_external_id",
        "client_id",
        # access token claims
        "iss",
        "aud",
        "sub",
        "act",
        "scope",
        "iat",
        "nbf",
        "exp",
        "jti",
        "organization_name",
    }
)


class LogLevel(str, Enum):
    debug = "debug"
    info = "info"
    warning = "warning"
    error = "error"
    critical = "critical"


class ConfigApp(BaseModel):
    loglevel: LogLevel = Field(default=LogLevel.info)


class ConfigUvicorn(BaseModel):
    swagger_enabled: bool = Field(default=False)
    docs_url: str = Field(default="/docs")
    redoc_url: str = Field(default="/redoc")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8532, gt=0, lt=65535)
    reload: bool = Field(default=True)
    reload_delay: float = Field(default=1)
    reload_dirs: list[str] = Field(default=["app"])
    use_ssl: bool = Field(default=False)
    ssl_base_dir: str | None = None
    ssl_cert_file: str | None = None
    ssl_key_file: str | None = None
    root_path: str = Field(default="")


class ConfigTelemetry(BaseModel):
    enabled: bool = Field(default=False)
    endpoint: str | None = None
    service_name: str | None = None
    tracer_name: str | None = None


class ConfigStats(BaseModel):
    enabled: bool = Field(default=False)
    host: str | None = None
    port: int | None = None
    module_name: str | None = None


class ConfigManagementApi(BaseModel):
    mock_enabled: bool = Field(default=False)
    base_url: str = Field(default="http://localhost")
    subroute: str = Field(default="example")
    mock_scopes: list[str] | None = Field(default=None)
    client_cert: str | None = Field(default=None)
    client_key: str | None = Field(default=None)
    verify_ca: str | bool = Field(default=True)
    timeout_seconds: int = Field(default=5, gt=0)

    @model_validator(mode="after")
    def validate_enabled(self) -> Self:
        if self.mock_enabled:
            if not self.mock_scopes or len(self.mock_scopes) == 0:
                raise ValueError(
                    "mock_scopes cannot be empty when management_api is disabled. Check config `management_api`"
                )
        elif self.mock_scopes and len(self.mock_scopes) > 0:
            raise ValueError(
                "mock_scopes should be empty when management_api mock is disabled. Check config `management_api`"
            )

        return self

    @field_validator("mock_scopes", mode="before")
    @classmethod
    def validate_mock_scopes(cls, v: Any) -> list[str] | None:
        if isinstance(v, str):
            return v.split() or None
        return v if v is None or isinstance(v, list) else None


class ConfigOAuth(BaseModel):
    base_url: str = Field(default="http://localhost")
    access_token_lifetime_seconds: int = Field(default=3600, gt=0)
    allowed_audiences: set[str] = Field(default_factory=set)
    token_request_additional_context_keys: list[str] = Field(default=[])
    # The type of an organization_external_id that a client sends without a type prefix: ura for the NVI, oin for
    # the PRS. Removed once clients send external ids only (gfmodules-coordination-private#1104).
    default_external_id_type: IdentifierType = Field(default=IdentifierType.OIN)

    @field_validator("token_request_additional_context_keys", mode="before")
    @classmethod
    def parse_space_separated_token_request_additional_context_keys(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.split()
        return v

    @field_validator("token_request_additional_context_keys", mode="after")
    @classmethod
    def reject_reserved_token_request_additional_context_keys(cls, v: list[str]) -> list[str]:
        reserved = sorted(set(v) & RESERVED_TOKEN_REQUEST_CONTEXT_KEYS)
        if reserved:
            raise ValueError(
                "token_request_additional_context_keys may not contain reserved keys: " + ", ".join(reserved)
            )
        return v

    @field_validator("allowed_audiences", mode="before")
    @classmethod
    def parse_space_separated_allowed_audiences(cls, v: Any) -> Any:
        if isinstance(v, str):
            return set(v.split())
        return v


class ConfigJwks(BaseModel):
    cert_dir: str = Field(default="")
    kid_list: str = Field(default="")
    active_kid: str = Field(default="")


class ConfigLogging(GFConfigLogging):
    _split_console_streams = field_validator("console_streams", mode="before")(split_comma_separated())
    _split_syslog_streams = field_validator("syslog_streams", mode="before")(split_comma_separated())


class Config(BaseModel):
    app: ConfigApp
    logging: ConfigLogging
    telemetry: ConfigTelemetry
    stats: ConfigStats
    oauth: ConfigOAuth
    jwks: ConfigJwks
    uvicorn: ConfigUvicorn
    management_api: ConfigManagementApi


def read_ini_file(path: str) -> Any:
    ini_data = configparser.ConfigParser()
    ini_data.read(path)

    ret = {}
    for section in ini_data.sections():
        ret[section] = dict(ini_data[section])
        remove_empty_values(ret[section])
    return ret


def remove_empty_values(section: dict[str, Any]) -> None:
    for key in list(section.keys()):
        if section[key] == "":
            del section[key]


def reset_config() -> None:
    global _CONFIG
    _CONFIG = None


def set_config(config: Config) -> None:
    global _CONFIG
    _CONFIG = config


def config_path() -> str:
    return os.environ.get(_ENVIRONMENT_CONFIG_PATH_NAME) or _PATH


def get_config(path: str | None = None) -> Config:
    global _CONFIG

    if _CONFIG is not None:
        return _CONFIG

    if path is None:
        path = config_path()

    # To be inline with other python code, we use INI-type files for configuration. Since this isn't
    # a standard format for pydantic, we need to do some manual parsing first.
    ini_data = read_ini_file(path)

    _CONFIG = Config.model_validate(ini_data)

    return _CONFIG
