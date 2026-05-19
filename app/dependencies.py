import inject

from app.config import Config
from app.db.db import Database
from app.services.jwks import JwksService
from app.services.oauth import OAuthService
from app.services.oauth_grants.client_credential_service import ClientCredentialsGrantService
from app.services.oauth_grants.refresh_grant_service import RefreshTokenGrantService
from oauth_client.service import ClientOAuthService


def get_default_config() -> Config:
    return inject.instance(Config)


def get_database() -> Database:
    return inject.instance(Database)


def get_jwks_service() -> JwksService:
    return inject.instance(JwksService)


def get_oauth_service() -> OAuthService:
    return inject.instance(OAuthService)


def get_client_oauth_service() -> ClientOAuthService:
    return inject.instance(ClientOAuthService)


def get_client_credentials_grant_service() -> ClientCredentialsGrantService:
    return inject.instance(ClientCredentialsGrantService)


def get_refresh_token_grant_service() -> RefreshTokenGrantService:
    return inject.instance(RefreshTokenGrantService)
