import logging
from pathlib import Path

import inject
from pydantic import ValidationError

from app.config import PROJECT_ROOT, Config, read_ini_file
from app.db.db import Database
from app.services.ca import CaService
from app.services.client_oauth import ClientOAuthService
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.oauth import OAuthService

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_INI_FILE = PROJECT_ROOT / "app.conf"


def _load_default_config(config_path: Path) -> Config:
    # To be inline with other python code, we use INI-type files for configuration. Since this isn't
    # a standard format for pydantic, we need to do some manual parsing first.
    ini_data = read_ini_file(config_path)

    try:
        # Convert database.retry_backoff to a list of floats
        if "retry_backoff" in ini_data["database"] and isinstance(ini_data["database"]["retry_backoff"], str):
            # convert the string to a list of floats
            ini_data["database"]["retry_backoff"] = [float(i) for i in ini_data["database"]["retry_backoff"].split(",")]

        config = Config(**ini_data)
    except ValidationError as e:
        logger.error(f"Configuration validation error: {e}")
        raise e

    return config


def container_config(binder: inject.Binder) -> None:
    config = _load_default_config(DEFAULT_CONFIG_INI_FILE)
    binder.bind(Config, config)

    db = Database(config_database=config.database)
    binder.bind(Database, db)

    oauth_service = OAuthService(db, config.oauth)
    binder.bind(OAuthService, oauth_service)

    client_oauth_service = ClientOAuthService(config.client_oauth)
    binder.bind(ClientOAuthService, client_oauth_service)

    jwks_service = JwksService(config.jwks)
    binder.bind(JwksService, jwks_service)

    jwt_service = JwtService(config.oauth.x5c_ca_certs)
    binder.bind(JwtService, jwt_service)

    ca_service = CaService(config.oauth)
    binder.bind(CaService, ca_service)


def configure() -> None:
    inject.configure(container_config, once=True)
