import pytest

from app.config import ConfigOIN
from app.models.oin import OinNumber
from app.models.ura import UraNumber
from app.services.oin import _MOCK_OIN_MAP, OinService


@pytest.fixture
def config() -> ConfigOIN:
    return ConfigOIN(mock_enabled=True)


@pytest.fixture
def service(config: ConfigOIN) -> OinService:
    return OinService(config=config)


def test_known_oin_returns_ura_and_scope(service: OinService) -> None:
    oin = OinNumber("00000001000000000001")
    result = service.find_oin(oin)
    assert result is not None
    ura, scope = result
    assert isinstance(ura, UraNumber)
    assert isinstance(scope, str)
    assert len(scope) > 0


def test_known_oin_returns_correct_ura(service: OinService) -> None:
    oin = OinNumber("00000001000000000001")
    result = service.find_oin(oin)
    assert result is not None
    ura, _ = result
    assert ura == UraNumber("00000001")


def test_known_oin_returns_correct_scope(service: OinService) -> None:
    oin = OinNumber("00000001000000000001")
    result = service.find_oin(oin)
    assert result is not None
    _, scope = result
    assert scope == "system"


def test_unknown_oin_returns_none(service: OinService) -> None:
    oin = OinNumber("99999999999999999999")
    result = service.find_oin(oin)
    assert result is None


def test_all_mock_entries_are_resolvable(service: OinService) -> None:
    for oin_value in _MOCK_OIN_MAP:
        oin = OinNumber(oin_value)
        result = service.find_oin(oin)
        assert result is not None, f"OIN {oin_value} should resolve but returned None"


def test_all_mock_entries_return_valid_ura(service: OinService) -> None:
    for oin_value, (expected_ura, _) in _MOCK_OIN_MAP.items():
        oin = OinNumber(oin_value)
        result = service.find_oin(oin)
        assert result is not None
        ura, _ = result
        assert ura == expected_ura


def test_all_mock_entries_return_valid_scope(service: OinService) -> None:
    for oin_value, (_, expected_scope) in _MOCK_OIN_MAP.items():
        oin = OinNumber(oin_value)
        result = service.find_oin(oin)
        assert result is not None
        _, scope = result
        assert scope == expected_scope
