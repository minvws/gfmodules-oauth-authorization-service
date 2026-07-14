from app.config import ConfigManagementApi
from app.services.management_api.api import ManagementApiService
from app.services.management_api.mock import MockManagementApi


class ManagementApiServiceFactory:
    @staticmethod
    def create(config: ConfigManagementApi) -> ManagementApiService:
        if not config.mock_enabled:
            return MockManagementApi(config)
        return ManagementApiService(config)
