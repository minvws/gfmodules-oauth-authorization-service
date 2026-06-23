from app.config import ConfigManagementApi
from app.services.client_certificate import ClientCertificateService
from app.services.jwt import JwtService
from app.services.management_api.api import ManagementApiService
from app.services.management_api.mock import MockManagementApi
from app.services.management_api.nvi import NVIManagementApi
from app.services.management_api.prs import PRSManagementApi
from app.services.oauth.nvi import NVIOAuthService
from app.services.oauth.prs import PrsOAuthService
from app.services.oauth.service import OAuthService
from app.services.oauth_grants.client_credential_service import ClientCredentialsService
from app.services.oauth_grants.nvi_credentials_grant import (
    NviClientCredentialsGrantService,
)
from app.services.oauth_grants.prs_credentials_grant import (
    PrsClientCredentialsGrantService,
)


class InvalidClassException(TypeError):
    def __init__(self, base_cls: str, target_cls: str, app_mode: str) -> None:
        super().__init__(f"`{base_cls}` should be an instance of `{target_cls}` when config set to `{app_mode}`")


class OAuthGrandServiceFactory:
    @staticmethod
    def create(
        config: ConfigManagementApi,
        oauth_service: OAuthService,
        jwt_service: JwtService,
        client_certificate_service: ClientCertificateService,
        management_api_service: ManagementApiService,
    ) -> ClientCredentialsService:
        match config.app:
            case "prs":
                no_mock = not isinstance(management_api_service, MockManagementApi)
                no_prs = not isinstance(management_api_service, PRSManagementApi)
                if no_mock and no_prs:
                    raise InvalidClassException("ManagementApi", "PrsManagementApi", "prs")

                if not isinstance(oauth_service, PrsOAuthService):
                    raise InvalidClassException("OAuthService", "PrsOAuthService", "prs")
                return PrsClientCredentialsGrantService(
                    oauth_service=oauth_service,
                    jwt_service=jwt_service,
                    client_certificate_service=client_certificate_service,
                    management_api_service=management_api_service,
                )
            case "nvi":
                no_mock = not isinstance(management_api_service, MockManagementApi)
                no_nvi = not isinstance(management_api_service, NVIManagementApi)
                if no_mock and no_nvi:
                    raise InvalidClassException("ManagementApi", "NviManagementApi", "nvi")

                if not isinstance(oauth_service, NVIOAuthService):
                    raise InvalidClassException("OAuthService", "NviOauthService", "nvi")

                return NviClientCredentialsGrantService(
                    oauth_service=oauth_service,
                    jwt_service=jwt_service,
                    client_certificate_service=client_certificate_service,
                    management_api_service=management_api_service,
                )
