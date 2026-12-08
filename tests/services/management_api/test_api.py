from typing import Any
from uuid import UUID

import pytest
import requests
from pytest_mock import MockerFixture
from requests import HTTPError

from app.config import ConfigManagementApi
from app.models.external_id import ExternalId
from app.models.registration_result import RegistrationResult
from app.services.management_api.api import ManagementApiService
from app.services.management_api.exceptions import (
    InvalidRequestFieldsError,
    ManagementApiError,
    ManagementApiUnavailableError,
    RegistrationNotFoundError,
)

CLIENT_ID = UUID("11111111-1111-1111-1111-111111111111")
ORGANIZATION_ID = ExternalId("oin:00000002000000020000")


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
    return ExternalId("oin:00000000123412340000")


@pytest.fixture
def mock_client_domains():
    return ["CLIENT_COMMON_NAME"]


@pytest.fixture
def management_api(management_api_config):
    return ManagementApiService(management_api_config)


def _validation_error(field: str) -> dict[str, Any]:
    return {"detail": [{"loc": ["body", field], "msg": "invalid", "type": "value_error"}]}


def _stub_response(
    mocker: MockerFixture,
    status_code: int,
    json_body: Any | None = None,
    json_raises: bool = False,
) -> Any:
    response = mocker.Mock()
    response.status_code = status_code
    if json_raises:
        response.json.side_effect = ValueError("no json")
    else:
        response.json.return_value = json_body
    if status_code >= 400:
        response.raise_for_status.side_effect = HTTPError(response=response)
    else:
        response.raise_for_status.return_value = None
    return response


def _resolve(management_api: ManagementApiService, org_id: ExternalId, domains: list[str]) -> RegistrationResult:
    return management_api.resolve(
        organization_external_id=ORGANIZATION_ID,
        client_id=CLIENT_ID,
        certificate_organization_identifier=org_id,
        client_domains=domains,
        token_request_context={},
    )


def test_resolve_success(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(
        mocker,
        200,
        {"scopes": "epd:read epd:write", "organization_name": "some-name", "matched_domain": "CLIENT_COMMON_NAME"},
    )
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    result = _resolve(management_api, mock_client_organization_id, mock_client_domains)

    assert result == RegistrationResult(
        allowed_scopes=["epd:read", "epd:write"], organization_name="some-name", matched_domain="CLIENT_COMMON_NAME"
    )
    management_api._http_service.do_request.assert_called_once_with(  # type: ignore
        method="POST",
        sub_route="/resolve",
        data={
            "certificate_organization_identifier": mock_client_organization_id,
            "certificate_domains": mock_client_domains,
            "organization_external_id": ORGANIZATION_ID,
            "client_id": str(CLIENT_ID),
        },
    )


def test_resolve_success_passes_token_request_context(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(
        mocker,
        200,
        {"scopes": "epd:read epd:write", "organization_name": "some-name", "matched_domain": "CLIENT_COMMON_NAME"},
    )
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    result = management_api.resolve(
        organization_external_id=ORGANIZATION_ID,
        client_id=CLIENT_ID,
        certificate_organization_identifier=mock_client_organization_id,
        client_domains=mock_client_domains,
        token_request_context={"request": "context"},
    )

    assert result == RegistrationResult(
        allowed_scopes=["epd:read", "epd:write"], organization_name="some-name", matched_domain="CLIENT_COMMON_NAME"
    )
    management_api._http_service.do_request.assert_called_once_with(  # type: ignore
        method="POST",
        sub_route="/resolve",
        data={
            "certificate_organization_identifier": mock_client_organization_id,
            "certificate_domains": mock_client_domains,
            "organization_external_id": ORGANIZATION_ID,
            "client_id": str(CLIENT_ID),
            "request": "context",
        },
    )


def test_resolve_not_found_raises_registration_not_found(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(mocker, 404)
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(RegistrationNotFoundError):
        _resolve(management_api, mock_client_organization_id, mock_client_domains)


def test_resolve_422_on_caller_field_raises_invalid_organization_id(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(mocker, 422, _validation_error("organization_external_id"))
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(InvalidRequestFieldsError) as exc_info:
        _resolve(management_api, mock_client_organization_id, mock_client_domains)
    assert "organization_external_id" in str(exc_info.value)


def test_resolve_422_reports_only_the_invalid_caller_fields(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    body = {
        "detail": [
            {"loc": ["body", "organization_external_id"], "msg": "invalid", "type": "value_error"},
            {"loc": ["body", "certificate_organization_identifier"], "msg": "invalid", "type": "value_error"},
        ]
    }
    mock_response = _stub_response(mocker, 422, body)
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(InvalidRequestFieldsError) as exc_info:
        management_api.resolve(
            organization_external_id=ORGANIZATION_ID,
            client_id=CLIENT_ID,
            certificate_organization_identifier=mock_client_organization_id,
            client_domains=mock_client_domains,
            token_request_context={"custom_field": "value"},
        )
    message = str(exc_info.value)
    assert "organization_external_id" in message
    assert "certificate_organization_identifier" not in message


def test_resolve_422_on_non_caller_field_raises_management_api_error(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(mocker, 422, _validation_error("certificate_organization_identifier"))
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(ManagementApiError) as exc_info:
        _resolve(management_api, mock_client_organization_id, mock_client_domains)
    assert not isinstance(exc_info.value, (RegistrationNotFoundError, InvalidRequestFieldsError))


def test_resolve_422_with_unparseable_body_raises_management_api_error(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(mocker, 422, json_raises=True)
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(ManagementApiError):
        _resolve(management_api, mock_client_organization_id, mock_client_domains)


@pytest.mark.parametrize("status_code", [400, 401, 403, 409, 500, 502, 503])
def test_resolve_other_errors_raise_management_api_error(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
    status_code: int,
) -> None:
    mock_response = _stub_response(mocker, status_code)
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(ManagementApiError) as exc_info:
        _resolve(management_api, mock_client_organization_id, mock_client_domains)
    assert not isinstance(exc_info.value, (RegistrationNotFoundError, InvalidRequestFieldsError))


def test_resolve_missing_response_body_raises_management_api_error(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(mocker, 200, {"scopes": "epd:read epd:write"})
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    with pytest.raises(ManagementApiError):
        management_api.resolve(
            organization_external_id=ORGANIZATION_ID,
            client_id=CLIENT_ID,
            certificate_organization_identifier=mock_client_organization_id,
            client_domains=mock_client_domains,
            token_request_context={"request": "context"},
        )


def test_resolve_context_cannot_override_verified_fields(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
) -> None:
    mock_response = _stub_response(
        mocker,
        200,
        {"scopes": "epd:read", "organization_name": "some-name", "matched_domain": "CLIENT_COMMON_NAME"},
    )
    mocker.patch.object(management_api._http_service, "do_request", return_value=mock_response)

    management_api.resolve(
        organization_external_id=ORGANIZATION_ID,
        client_id=CLIENT_ID,
        certificate_organization_identifier=mock_client_organization_id,
        client_domains=mock_client_domains,
        token_request_context={
            "certificate_organization_identifier": "00000009999999990000",
            "certificate_domains": "attacker.example",
            "organization_external_id": "other-org",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "org_oin": "00000003000000030000",
        },
    )

    management_api._http_service.do_request.assert_called_once_with(  # type: ignore
        method="POST",
        sub_route="/resolve",
        data={
            "certificate_organization_identifier": mock_client_organization_id,
            "certificate_domains": mock_client_domains,
            "organization_external_id": ORGANIZATION_ID,
            "client_id": str(CLIENT_ID),
            "org_oin": "00000003000000030000",
        },
    )


@pytest.mark.parametrize("failure", [requests.ConnectionError("refused"), requests.Timeout("too slow")])
def test_resolve_reports_an_unreachable_management_api_as_unavailable(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    mock_client_organization_id: ExternalId,
    mock_client_domains: list[str],
    failure: requests.RequestException,
) -> None:
    mocker.patch.object(management_api._http_service, "do_request", side_effect=failure)

    with pytest.raises(ManagementApiUnavailableError):
        _resolve(management_api, mock_client_organization_id, mock_client_domains)


@pytest.mark.parametrize(
    ("ok", "failure", "error"),
    [
        pytest.param(True, None, None, id="healthy"),
        pytest.param(False, None, "management-api returned status 503", id="status"),
        pytest.param(
            True, requests.ConnectionError("refused"), "management-api check failed: ConnectionError", id="unreachable"
        ),
        pytest.param(True, OSError("invalid certificate path"), "management-api check failed: OSError", id="tls"),
    ],
)
def test_health_error_names_why_the_management_api_is_unhealthy(
    mocker: MockerFixture,
    management_api: ManagementApiService,
    ok: bool,
    failure: Exception | None,
    error: str | None,
) -> None:
    response = mocker.Mock(ok=ok, status_code=200 if ok else 503)
    mocker.patch.object(management_api._http_service, "do_request", return_value=response, side_effect=failure)

    assert management_api.health_error() == error
