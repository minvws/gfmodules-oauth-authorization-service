from typing import Literal

from app.config import ConfigOAuth
from app.services.jwks import JwksService
from app.services.oauth.nvi import NVIOAuthService
from app.services.oauth.prs import PrsOAuthService
from app.services.oauth.service import OAuthService


class OAuthServiceFactory:
    @staticmethod
    def create(app: Literal["nvi", "prs"], config: ConfigOAuth, jwks_service: JwksService) -> OAuthService:
        match app:
            case "prs":
                return PrsOAuthService(config=config, jwks_service=jwks_service)
            case "nvi":
                return NVIOAuthService(config=config, jwks_service=jwks_service)
