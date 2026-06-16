from app.config import ConfigManagementApi
from app.services.management_api.factory import ManagementApiServiceFactory
from app.services.management_api.mock import MockManagementApi
from app.services.management_api.nvi import NVIManagementApi
from app.services.management_api.prs import PRSManagementApi


def test_create_returns_mock_management_api_when_disabled() -> None:
    # Setup config with enabled=False
    config = ConfigManagementApi(
        app="nvi",
        enabled=False,
        base_url="http://localhost",
        subroute="/test",
        mock_scopes=["scope1", "scope2"],
    )

    # Create service
    service = ManagementApiServiceFactory.create(config)

    # Verify it's a MockManagementApi instance
    assert isinstance(service, MockManagementApi)


def test_create_returns_prs_management_api_when_app_is_prs() -> None:
    # Setup config with app=prs
    config = ConfigManagementApi(app="prs", enabled=True, base_url="http://localhost", subroute="/test")

    # Create service
    service = ManagementApiServiceFactory.create(config)

    # Verify it's a PRSManagementApi instance
    assert isinstance(service, PRSManagementApi)


def test_create_returns_nvi_management_api_when_app_is_nvi_and_enabled() -> None:
    # Setup config with app=nvi and enabled=True
    config = ConfigManagementApi(app="nvi", enabled=True, base_url="http://localhost", subroute="/test")

    # Create service
    service = ManagementApiServiceFactory.create(config)

    # Verify it's a NVIManagementApi instance
    assert isinstance(service, NVIManagementApi)


def test_create_returns_nvi_management_api_when_app_is_default_and_enabled() -> None:
    # Setup config with default app and enabled=True
    config = ConfigManagementApi(enabled=True, base_url="http://localhost", subroute="/test")

    # Create service
    service = ManagementApiServiceFactory.create(config)

    # Verify it's a NVIManagementApi instance (default app is nvi)
    assert isinstance(service, NVIManagementApi)
