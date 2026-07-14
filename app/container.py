import logging

import inject

from app.config import Config, get_config
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.management_api.api import ManagementApiService
from app.services.management_api.factory import ManagementApiServiceFactory
from app.services.oauth.oauth_service import OAuthService

logger = logging.getLogger(__name__)


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    binder.bind(Config, config)

    jwks_service = JwksService(config.jwks)
    binder.bind(JwksService, jwks_service)

    management_api_service = ManagementApiServiceFactory.create(config.management_api)
    binder.bind(ManagementApiService, management_api_service)

    oauth_service = OAuthService(
        config=config.oauth, jwks_service=jwks_service, management_api_service=management_api_service
    )
    binder.bind(OAuthService, oauth_service)

    jwt_service = JwtService(
        x5c_ca_certs=config.oauth.x5c_ca_certs,
        allowed_audiences=config.oauth.allowed_audiences,
    )
    binder.bind(JwtService, jwt_service)


def configure() -> None:
    inject.configure(container_config, once=True)
