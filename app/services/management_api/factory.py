from app.config import ConfigManagementApi
from app.services.management_api.api import ManagementApiService
from app.services.management_api.nvi import NVIManagementApi
from app.services.management_api.prs import PRSManagementApi


class ManagementApiServiceFactory:
    @staticmethod
    def create(config: ConfigManagementApi) -> ManagementApiService:
        if config.app == "prs":
            return PRSManagementApi(config)

        return NVIManagementApi(config)
