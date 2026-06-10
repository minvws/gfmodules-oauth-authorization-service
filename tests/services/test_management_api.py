from unittest.mock import MagicMock, patch

import pytest

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.models.ura import UraNumber
from app.services.management_api import ManagementApiService

_OIN = Oin("00000001000000000001")


@pytest.fixture
def config() -> ConfigManagementApi:
    return ConfigManagementApi(
        base_url="https://example.com/api",
    )


@pytest.fixture
def service(config: ConfigManagementApi) -> ManagementApiService:
    config.enabled = False
    return ManagementApiService(config=config)


@pytest.fixture
def service_management_api_enabled(config: ConfigManagementApi) -> ManagementApiService:
    config.enabled = True
    return ManagementApiService(config=config)


def _mock_response(entries: list[dict[str, str]]) -> MagicMock:
    response = MagicMock()
    response.json.return_value = entries
    return response


def test_known_oin_returns_ura(
    service_management_api_enabled: ManagementApiService,
) -> None:
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}]),
    ):
        result = service_management_api_enabled.find_oin(_OIN)
    assert isinstance(result, UraNumber)


def test_known_oin_returns_correct_ura(
    service_management_api_enabled: ManagementApiService,
) -> None:
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}]),
    ):
        result = service_management_api_enabled.find_oin(_OIN)
    assert result == UraNumber("00000001")


def test_unknown_oin_returns_none(
    service_management_api_enabled: ManagementApiService,
) -> None:
    oin = Oin("99999999999999999999")
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([]),
    ):
        result = service_management_api_enabled.find_oin(oin)
    assert result is None
