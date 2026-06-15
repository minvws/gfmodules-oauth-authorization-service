import logging

import inject

from app.config import Config, get_config
from app.services.ca import CaService
from app.services.client_certificate import ClientCertificateService
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.management_api.api import ManagementApiService
from app.services.management_api.factory import ManagementApiServiceFactory
from app.services.oauth.factory import OAuthServiceFactory
from app.services.oauth.service import OAuthService
from app.services.oauth_grants.client_credential_service import (
    ClientCredentialsService,
)
from app.services.oauth_grants.factory import OAuthGrandServiceFactory

logger = logging.getLogger(__name__)


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    binder.bind(Config, config)

    jwks_service = JwksService(config.jwks)
    binder.bind(JwksService, jwks_service)

    # oauth_service = OAuthService(config.oauth, jwks_service)
    oauth_service = OAuthServiceFactory.create(
        app=config.management_api.app, config=config.oauth, jwks_service=jwks_service
    )
    binder.bind(OAuthService, oauth_service)

    jwt_service = JwtService(
        expected_audience=config.oauth.expected_audience or config.oauth.base_url + "/token",
        x5c_ca_certs=config.oauth.x5c_ca_certs,
        allowed_scopes=config.oauth.allowed_scopes,
        allowed_audiences=config.oauth.allowed_audiences,
    )
    binder.bind(JwtService, jwt_service)

    ca_service = CaService(config.oauth)
    binder.bind(CaService, ca_service)

    client_certificate_service = ClientCertificateService(config.oauth, ca_service)
    binder.bind(ClientCertificateService, client_certificate_service)

    management_api_service = ManagementApiServiceFactory.create(config.management_api)
    binder.bind(ManagementApiService, management_api_service)

    client_credentials_grant_service = OAuthGrandServiceFactory.create(
        config=config.management_api,
        oauth_service=oauth_service,
        jwt_service=jwt_service,
        client_certificate_service=client_certificate_service,
        management_api_service=management_api_service,
    )
    binder.bind(ClientCredentialsService, client_credentials_grant_service)


def configure() -> None:
    inject.configure(container_config, once=True)
