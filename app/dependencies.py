import inject

from app.config import Config
from app.db.db import Database
from app.services.ca import CaService
from app.services.client_oauth import ClientOAuthService
from app.services.jwks import JwksService
from app.services.jwt import JwtService
from app.services.oauth import OAuthService


def get_default_config() -> Config:
    return inject.instance(Config)


def get_database() -> Database:
    return inject.instance(Database)


def get_jwks_service() -> JwksService:
    return inject.instance(JwksService)


def get_jwt_service() -> JwtService:
    return inject.instance(JwtService)


def get_oauth_service() -> OAuthService:
    return inject.instance(OAuthService)


def get_client_oauth_service() -> ClientOAuthService:
    return inject.instance(ClientOAuthService)


def get_ca_service() -> CaService:
    return inject.instance(CaService)
