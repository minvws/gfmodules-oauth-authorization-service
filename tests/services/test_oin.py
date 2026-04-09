from unittest.mock import MagicMock, patch

import pytest

from app.config import ConfigOIN
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.models.oin import OinNumber
from app.models.ura import UraNumber
from app.oauth_exceptions import OinValidationError
from app.services.oin import OinService

_OIN = OinNumber("00000001000000000001")


@pytest.fixture
def config() -> ConfigOIN:
    return ConfigOIN()


@pytest.fixture
def mock_ca() -> MagicMock:
    return MagicMock()


@pytest.fixture
def service(config: ConfigOIN, mock_ca: MagicMock) -> OinService:
    return OinService(config=config, ca_service=mock_ca)


@pytest.fixture
def service_oin_enabled(config: ConfigOIN, mock_ca: MagicMock) -> OinService:
    return OinService(config=config, ca_service=mock_ca, oin_enabled=True)


def _mock_response(entries: list[dict[str, str]]) -> MagicMock:
    response = MagicMock()
    response.json.return_value = entries
    return response


def test_known_oin_returns_ura(service: OinService) -> None:
    oin = OinNumber("00000001000000000001")
    with patch(
        "app.services.oin.requests.get", return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}])
    ):
        result = service.find_oin(oin)
    assert isinstance(result, UraNumber)


def test_known_oin_returns_correct_ura(service: OinService) -> None:
    oin = OinNumber("00000001000000000001")
    with patch(
        "app.services.oin.requests.get", return_value=_mock_response([{"ura_number": "00000001", "source_id": "src-1"}])
    ):
        result = service.find_oin(oin)
    assert result == UraNumber("00000001")


def test_unknown_oin_returns_none(service: OinService) -> None:
    oin = OinNumber("99999999999999999999")
    with patch("app.services.oin.requests.get", return_value=_mock_response([])):
        result = service.find_oin(oin)
    assert result is None


class TestValidateRefreshOin:
    def _entry(self, oin_number: str | None = str(_OIN), source_id: str | None = None) -> MagicMock:
        entry = MagicMock(spec=OAuthRefreshTokenEntity)
        entry.extra_claims = {"oin_number": oin_number, "source_id": source_id} if oin_number is not None else {}
        entry.ura_number = "00000001"
        return entry

    def test_returns_none_when_disabled(self, service: OinService) -> None:
        result = service.validate_refresh_oin(MagicMock(), self._entry())
        assert result is None

    def test_raises_when_no_oin_cert(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (False, None)
        with pytest.raises(OinValidationError, match="Failed to extract OIN certificate"):
            service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry())

    def test_raises_when_bad_oin_number(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (True, "not-an-oin-object")
        with pytest.raises(OinValidationError, match="Failed to extract valid OIN number"):
            service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry())

    def test_raises_when_oin_inactive(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (True, _OIN)
        service_oin_enabled.find_oin = MagicMock(return_value=None)  # type: ignore[method-assign]
        with pytest.raises(OinValidationError, match="OIN is inactive"):
            service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry())

    def test_raises_when_no_stored_oin(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (True, _OIN)
        service_oin_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
        with pytest.raises(OinValidationError, match="OIN mismatch"):
            service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry(oin_number=None))

    def test_raises_on_mismatch(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (True, _OIN)
        service_oin_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
        with pytest.raises(OinValidationError, match="OIN mismatch"):
            service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry(oin_number="99990000000000000000"))

    def test_returns_claims_on_success(self, service_oin_enabled: OinService, mock_ca: MagicMock) -> None:
        mock_ca.is_oin_certificate.return_value = (True, _OIN)
        service_oin_enabled.find_oin = MagicMock(return_value=UraNumber("00000001"))  # type: ignore[method-assign]
        result = service_oin_enabled.validate_refresh_oin(MagicMock(), self._entry(source_id="src-1"))
        assert result is not None
        assert result.oin_number == _OIN
        assert result.ura_number == UraNumber("00000001")
        assert result.source_id == "src-1"
