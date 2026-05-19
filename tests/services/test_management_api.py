from unittest.mock import MagicMock, patch

import pytest

from app.config import ConfigManagementApi
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.models.oin import Oin
from app.models.ura import UraNumber
from app.oauth_exceptions import OinValidationError
from app.services.client_certificate import ClientCertificateInfo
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


def test_known_oin_returns_ura(service_management_api_enabled: ManagementApiService) -> None:
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}]),
    ):
        result = service_management_api_enabled.find_oin(_OIN)
    assert isinstance(result, UraNumber)


def test_known_oin_returns_correct_ura(service_management_api_enabled: ManagementApiService) -> None:
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}]),
    ):
        result = service_management_api_enabled.find_oin(_OIN)
    assert result == UraNumber("00000001")


def test_unknown_oin_returns_none(service: ManagementApiService) -> None:
    oin = Oin("99999999999999999999")
    with patch("app.services.management_api.HttpService.do_request", return_value=_mock_response([])):
        result = service.find_oin(oin)
    assert result is None


def _entry(oin: str | None = str(_OIN), source_id: str | None = None, status: str | None = "active") -> MagicMock:
    entry = MagicMock(spec=OAuthRefreshTokenEntity)
    entry.extra_claims = {"oin": oin, "source_id": source_id, "status": status} if oin is not None else {}
    entry.ura_number = "00000001"
    return entry


def test_returns_none_when_disabled(service: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service.validate_refresh_oin(cert_info, _entry())


def test_raises_when_no_oin(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=None)
    with pytest.raises(OinValidationError, match="Failed to extract valid OIN"):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry())


def test_raises_when_oin_inactive(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service_management_api_enabled.find_oin = MagicMock(return_value=None)  # type: ignore[method-assign]
    with pytest.raises(OinValidationError, match="OIN is inactive"):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry())


def test_raises_when_no_stored_oin(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service_management_api_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
    with pytest.raises(OinValidationError, match="OIN not found in stored claims."):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry(oin=None))


def test_raises_on_mismatch(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service_management_api_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
    with pytest.raises(OinValidationError, match="OIN mismatch"):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry(oin="99990000000000000000"))


def test_no_raise_on_success(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service_management_api_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
    with patch(
        "app.services.management_api.HttpService.do_request",
        return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}]),
    ):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry())


def test_raises_on_inactive_status(service_management_api_enabled: ManagementApiService) -> None:
    cert_info = ClientCertificateInfo(cert_type="oin", fingerprint="fp", cert_pem="pem", oin=_OIN)
    service_management_api_enabled.find_oin = MagicMock(return_value=None)  # type: ignore[method-assign]
    with pytest.raises(OinValidationError, match="OIN is inactive"):
        service_management_api_enabled.validate_refresh_oin(cert_info, _entry(status="inactive"))
