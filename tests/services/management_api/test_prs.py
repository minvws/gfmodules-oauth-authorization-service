from unittest.mock import Mock, patch

import pytest

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.services.management_api.prs import PRSManagementApi


@pytest.fixture
def prs_management_api_config():
    return ConfigManagementApi(
        base_url="https://api.example.com",
        subroute="/resolve",
        client_cert="/path/to/cert.pem",
        client_key="/path/to/key.pem",
        verify_ca=True,
        timeout_seconds=30,
    )


@pytest.fixture
def mock_oin_prs() -> Oin:
    return Oin("12345678901234567890")


@pytest.fixture
def prs_management_api(
    prs_management_api_config: ConfigManagementApi,
) -> PRSManagementApi:
    return PRSManagementApi(prs_management_api_config)


def test_resolve_success(prs_management_api: PRSManagementApi, mock_oin_prs: Oin) -> None:
    # Mock the HTTP service response
    expected = "prs:read prs:write"
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = expected

    with patch.object(prs_management_api._http_service, "do_request", return_value=mock_response):
        result = prs_management_api.resolve(mock_oin_prs, "common_name_test", "mandate_id_test")

        assert result == expected
        prs_management_api._http_service.do_request.assert_called_once_with(  # type: ignore
            method="POST",
            sub_route="/resolve",
            data={
                "oin": "12345678901234567890",
                "common_name": "common_name_test",
                "mandate_id": "mandate_id_test",
            },
        )


def test_resolve_not_found(prs_management_api: PRSManagementApi, mock_oin_prs: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 404
    mock_response.json.return_value = {"details": "Not found"}

    with patch.object(prs_management_api._http_service, "do_request", return_value=mock_response):
        result = prs_management_api.resolve(mock_oin_prs, "common_name_test", "mandate_id_test")

        assert result is None


def test_resolve_empty_response(prs_management_api: PRSManagementApi, mock_oin_prs: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = None

    with patch.object(prs_management_api._http_service, "do_request", return_value=mock_response):
        result = prs_management_api.resolve(mock_oin_prs, "common_name_test", "mandate_id_test")

        assert result is None


def test_resolve_http_error(prs_management_api: PRSManagementApi, mock_oin_prs: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 500

    with patch.object(prs_management_api._http_service, "do_request", return_value=mock_response):
        result = prs_management_api.resolve(mock_oin_prs, "common_name_test", "mandate_id_test")

        assert result is None


def test_resolve_with_different_values(prs_management_api: PRSManagementApi, mock_oin_prs: Oin) -> None:
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "ura_number": "URA-67890",
        "other_field": "value",
    }

    with patch.object(prs_management_api._http_service, "do_request", return_value=mock_response):
        result = prs_management_api.resolve(mock_oin_prs, "different_common_name", "different_mandate_id")

        assert result == "{'ura_number': 'URA-67890', 'other_field': 'value'}"
        prs_management_api._http_service.do_request.assert_called_once_with(  # type: ignore
            method="POST",
            sub_route="/resolve",
            data={
                "oin": "12345678901234567890",
                "common_name": "different_common_name",
                "mandate_id": "different_mandate_id",
            },
        )
