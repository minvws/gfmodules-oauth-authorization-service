from typing import cast

import inject

from app.config import Config
from app.services.jwks import JwksService
from app.services.oauth.service import OAuthService
from app.services.oauth_grants.client_credential_service import (
    ClientCredentialsService,
)


def get_default_config() -> Config:
    return inject.instance(Config)


def get_jwks_service() -> JwksService:
    return inject.instance(JwksService)


def get_oauth_service() -> OAuthService:
    return cast(OAuthService, inject.instance(OAuthService))


def get_client_credentials_grant_service() -> ClientCredentialsService:
    return cast(ClientCredentialsService, inject.instance(ClientCredentialsService))
