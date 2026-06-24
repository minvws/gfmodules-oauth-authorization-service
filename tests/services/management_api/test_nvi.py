from unittest.mock import Mock, patch

import pytest

from app.config import ConfigManagementApi
from app.models.management_api.responses import NviResponse
from app.models.oin import Oin
from app.services.management_api.nvi import NVIManagementApi


@pytest.fixture
def nvi_management_api_config():
    return ConfigManagementApi(
        base_url="https://api.example.com",
        subroute="/resolve",
        client_cert="/path/to/cert.pem",
        client_key="/path/to/key.pem",
        verify_ca=True,
        timeout_seconds=30,
    )


@pytest.fixture
def mock_oin_nvi():
    return Oin("12345678901234567890")


@pytest.fixture
def nvi_management_api(nvi_management_api_config):
    return NVIManagementApi(nvi_management_api_config)


def test_resolve_success(nvi_management_api: NVIManagementApi, mock_oin_nvi: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"source_id": "source1", "scopes": "epd:read", "organization_name": "org1"}

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(oin=mock_oin_nvi, common_name="cn", org_ura="123456789")

        assert result == NviResponse(scopes=["epd:read"], source_id="source1", organization_name="org1")
        nvi_management_api._http_service.do_request.assert_called_once_with(  # type: ignore
            method="POST",
            sub_route="/resolve",
            data={
                "oin": mock_oin_nvi.value,
                "common_name": "cn",
                "org_ura": "123456789",
            },
        )


def test_resolve_not_found(nvi_management_api: NVIManagementApi, mock_oin_nvi: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 404
    mock_response.json.return_value = None

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(oin=mock_oin_nvi, common_name="on", org_ura="12345678")

        assert result is None


def test_resolve_http_error(nvi_management_api: NVIManagementApi, mock_oin_nvi: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 500

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(oin=mock_oin_nvi, common_name="some-name", org_ura="12345678")

        assert result is None
