from app.services.oauth.oauth_service import OAuthService

import inject

from app.config import Config
from app.services.jwks import JwksService


def get_default_config() -> Config:
    return inject.instance(Config)


def get_jwks_service() -> JwksService:
    return inject.instance(JwksService)


def get_oauth_service() -> OAuthService:
    return inject.instance(OAuthService)
