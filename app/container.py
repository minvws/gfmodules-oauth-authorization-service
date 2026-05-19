import logging

import inject

from app.config import Config, get_config
from app.db.db import Database
from app.services.ca import CaService
from app.services.client_certificate import ClientCertificateService
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.management_api import ManagementApiService
from app.services.oauth import OAuthService
from app.services.oauth_grants.client_credential_service import ClientCredentialsGrantService
from app.services.oauth_grants.refresh_grant_service import RefreshTokenGrantService

logger = logging.getLogger(__name__)


def container_config(binder: inject.Binder) -> None:
    config = get_config()

    binder.bind(Config, config)

    db = Database(config_database=config.database)
    binder.bind(Database, db)

    jwks_service = JwksService(config.jwks)
    binder.bind(JwksService, jwks_service)

    oauth_service = OAuthService(db, config.oauth, jwks_service)
    binder.bind(OAuthService, oauth_service)

    jwt_service = JwtService(
        expected_audience=config.oauth.expected_audience or config.oauth.base_url + "/oauth/token",
        x5c_ca_certs=config.oauth.x5c_ca_certs,
        allowed_scopes=config.oauth.allowed_scopes,
        allowed_audiences=config.oauth.allowed_audiences,
    )
    binder.bind(JwtService, jwt_service)

    ca_service = CaService(config.oauth)
    binder.bind(CaService, ca_service)

    client_certificate_service = ClientCertificateService(
        config.oauth, ca_service, management_api_enabled=config.management_api.enabled
    )
    binder.bind(ClientCertificateService, client_certificate_service)

    management_api_service = ManagementApiService(config.management_api)
    binder.bind(ManagementApiService, management_api_service)

    client_credentials_grant_service = ClientCredentialsGrantService(
        oauth_service=oauth_service,
        jwt_service=jwt_service,
        client_certificate_service=client_certificate_service,
        management_api_service=management_api_service,
    )
    binder.bind(ClientCredentialsGrantService, client_credentials_grant_service)

    refresh_token_grant_service = RefreshTokenGrantService(
        oauth_service=oauth_service,
        client_certificate_service=client_certificate_service,
        management_api_service=management_api_service,
    )
    binder.bind(RefreshTokenGrantService, refresh_token_grant_service)


def configure() -> None:
    inject.configure(container_config, once=True)
