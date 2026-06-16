from unittest.mock import Mock, patch

import pytest

from app.config import ConfigManagementApi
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


def test_resolve_success_with_source_id(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [{"source_id": "source1", "ura_number": "URA-12345"}]

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi, source_id="source1")

        assert result == "URA-12345"
        nvi_management_api._http_service.do_request.assert_called_once_with(
            method="GET",
            sub_route="/resolve",
            params={
                "oin": "12345678901234567890",
                "status": "active",
                "source_id": "source1",
            },
        )


def test_resolve_success_without_source_id(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [{"source_id": "source1", "ura_number": "URA-12345"}]

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi)

        assert result == "URA-12345"
        nvi_management_api._http_service.do_request.assert_called_once_with(
            method="GET",
            sub_route="/resolve",
            params={"oin": "12345678901234567890", "status": "active"},
        )


def test_resolve_not_found(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 404
    mock_response.json.return_value = None

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi)

        assert result is None


def test_resolve_empty_response(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = []

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi)

        assert result is None


def test_resolve_no_matching_source_id(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {"source_id": "source1", "ura_number": "URA-12345"},
        {"source_id": "source2", "ura_number": "URA-67890"},
    ]

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi, source_id="nonexistent")

        assert result is None


def test_resolve_http_error(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 500

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi)

        assert result is None


def test_resolve_none_source_id(nvi_management_api, mock_oin_nvi):
    # Mock the HTTP service response
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [{"source_id": "source1", "ura_number": "URA-12345"}]

    with patch.object(nvi_management_api._http_service, "do_request", return_value=mock_response):
        result = nvi_management_api.resolve(mock_oin_nvi, source_id=None)

        assert result == "URA-12345"
