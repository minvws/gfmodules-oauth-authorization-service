from typing import Any

import pytest

from app.models.oin import OinNumber


def test_valid_string_splits_prefix_and_number() -> None:
    oin = OinNumber("00000001000000000001")
    assert oin.prefix == "00000001"
    assert oin.number == "000000000001"


def test_value_returns_full_20_digit_string() -> None:
    oin = OinNumber("00000009111122220000")
    assert oin.value == "00000009111122220000"
    assert len(oin.value) == 20


def test_str_returns_full_value() -> None:
    oin = OinNumber("00000001000000000001")
    assert str(oin) == "00000001000000000001"


def test_repr_format() -> None:
    oin = OinNumber("00000001000000000001")
    assert repr(oin) == "OinNumber(00000001, 000000000001)"


def test_equality_same_value() -> None:
    oin_1 = OinNumber("00000001000000000001")
    oin_2 = OinNumber("00000001000000000001")
    assert oin_1 == oin_2


def test_inequality_different_value() -> None:
    oin_1 = OinNumber("00000001000000000001")
    oin_2 = OinNumber("00000002000000000002")
    assert oin_1 != oin_2


def test_equality_with_non_instance() -> None:
    oin = OinNumber("00000001000000000001")
    assert oin != "00000001000000000001"


def test_hashable_usable_as_dict_key() -> None:
    oin = OinNumber("00000001000000000001")
    d = {oin: "value"}
    assert d[OinNumber("00000001000000000001")] == "value"


@pytest.mark.parametrize(
    "invalid",
    [
        "0000000100000000001",
        "000000010000000000001",
        "0000000100000000000a",
        "abcdefghijklmnopqrst",
        "",
        None,
        12.34,
        [],
    ],
)
def test_invalid_values_raise_value_error(invalid: Any) -> None:
    with pytest.raises((ValueError, TypeError)):
        OinNumber(invalid)


def test_negative_int_raises_value_error() -> None:
    with pytest.raises(ValueError):
        OinNumber(-1)


def test_prefix_length_is_8() -> None:
    oin = OinNumber("12345678901234567890")
    assert len(oin.prefix) == 8


def test_number_length_is_12() -> None:
    oin = OinNumber("12345678901234567890")
    assert len(oin.number) == 12
