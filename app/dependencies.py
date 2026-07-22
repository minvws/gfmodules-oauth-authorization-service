import inject

from app.config import Config
from app.services.jwks import JwksService
from app.services.management_api.api import ManagementApiService
from app.services.oauth.oauth_service import OAuthService


def get_default_config() -> Config:
    return inject.instance(Config)


def get_jwks_service() -> JwksService:
    return inject.instance(JwksService)


def get_oauth_service() -> OAuthService:
    return inject.instance(OAuthService)


def get_management_api_service() -> ManagementApiService:
    return inject.instance(ManagementApiService)
