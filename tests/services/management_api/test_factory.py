from app.config import ConfigManagementApi
from app.services.management_api.api import ManagementApiService
from app.services.management_api.factory import ManagementApiServiceFactory
from app.services.management_api.mock import MockManagementApi


def test_create_returns_mock_management_api_when_mock_enabled() -> None:
    config = ConfigManagementApi(mock_enabled=True, mock_scopes=["a"])

    service = ManagementApiServiceFactory.create(config)

    assert isinstance(service, MockManagementApi)


def test_create_returns_management_api_when_mock_not_enabled() -> None:
    config = ConfigManagementApi(mock_enabled=False)

    service = ManagementApiServiceFactory.create(config)

    assert isinstance(service, ManagementApiService)
