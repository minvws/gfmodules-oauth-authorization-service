import logging

import inject

from app.config import Config, get_config
from app.db.db import Database
from app.services.ca import CaService
from app.services.client_oauth import ClientOAuthService
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.oauth import OAuthService

logger = logging.getLogger(__name__)


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    binder.bind(Config, config)

    db = Database(config_database=config.database)
    binder.bind(Database, db)

    oauth_service = OAuthService(db, config.oauth)
    binder.bind(OAuthService, oauth_service)

    client_oauth_service = ClientOAuthService(config.client_oauth)
    binder.bind(ClientOAuthService, client_oauth_service)

    jwks_service = JwksService(config.jwks)
    binder.bind(JwksService, jwks_service)

    jwt_service = JwtService(
        expected_audience=config.oauth.expected_audience or config.oauth.base_url + "/oauth/token",
        x5c_ca_certs=config.oauth.x5c_ca_certs,
        allowed_scopes=config.oauth.allowed_scopes,
        allowed_audiences=config.oauth.allowed_audiences,
    )
    binder.bind(JwtService, jwt_service)

    ca_service = CaService(config.oauth)
    binder.bind(CaService, ca_service)


def configure() -> None:
    inject.configure(container_config, once=True)
