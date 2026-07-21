import pytest
from pytest_mock import MockerFixture
from requests import HTTPError

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.models.registration_result import RegistrationResult
from app.oauth_exceptions import OAuthServerError
from app.services.management_api.api import ManagementApiService


@pytest.fixture
def management_api_config():
    return ConfigManagementApi(
        base_url="https://api.example.com",
        subroute="/resolve",
        client_cert="/path/to/cert.pem",
        client_key="/path/to/key.pem",
        verify_ca=True,
        timeout_seconds=30,
    )


@pytest.fixture
def mock_client_organization_id():
    return Oin("00000000123412340000")


@pytest.fixture
def mock_client_common_name():
    return "CLIENT_COMMON_NAME"


@pytest.fixture
def management_api(management_api_config):
    return ManagementApiService(management_api_config)


def test_resolve_success(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: Oin,
    mock_client_common_name: str,
) -> None:
    # Mock the HTTP service response
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "scopes": "epd:read epd:write",
        "organization_name": "some-name",
    }

    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    result = management_api.resolve(
        organization_id="some-id",
        client_organization_id=mock_client_organization_id,
        client_common_name=mock_client_common_name,
        token_request_context={},
    )

    assert result == RegistrationResult(allowed_scopes=["epd:read", "epd:write"], organization_name="some-name")
    management_api._http_service.do_request.assert_called_once_with(  # type: ignore
        method="POST",
        sub_route="/resolve",
        data={
            "organization_id": "some-id",
            "client_organization_id": mock_client_organization_id,
            "client_common_name": mock_client_common_name,
        },
    )


def test_resolve_success_passes_token_request_context(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: Oin,
    mock_client_common_name: str,
) -> None:
    # Mock the HTTP service response
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "scopes": "epd:read epd:write",
        "organization_name": "some-name",
    }

    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    result = management_api.resolve(
        organization_id="some-id",
        client_organization_id=mock_client_organization_id,
        client_common_name=mock_client_common_name,
        token_request_context={"request": "context"},
    )

    assert result == RegistrationResult(allowed_scopes=["epd:read", "epd:write"], organization_name="some-name")
    management_api._http_service.do_request.assert_called_once_with(  # type: ignore
        method="POST",
        sub_route="/resolve",
        data={
            "organization_id": "some-id",
            "client_organization_id": mock_client_organization_id,
            "client_common_name": mock_client_common_name,
            "request": "context",
        },
    )


def test_resolve_not_found(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: Oin,
    mock_client_common_name: str,
) -> None:
    # Mock the HTTP service response
    mock_response = mocker.Mock()
    mock_response.configure_mock(**{"status_code": 404, "raise_for_status.side_effect": HTTPError})

    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(HTTPError) as httpError:
        management_api.resolve(
            organization_id="some-id",
            client_organization_id=mock_client_organization_id,
            client_common_name=mock_client_common_name,
            token_request_context={},
        )
        assert httpError.value.response.status_code == 404


def test_resolve_missing_response(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: Oin,
    mock_client_common_name: str,
) -> None:
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "scopes": "epd:read epd:write",
    }

    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(OAuthServerError):
        management_api.resolve(
            organization_id="some-id",
            client_organization_id=mock_client_organization_id,
            client_common_name=mock_client_common_name,
            token_request_context={"request": "context"},
        )
