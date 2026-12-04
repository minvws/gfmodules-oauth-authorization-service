from typing import Any

import pytest

from app.models.external_id import ExternalId, IdentifierType


@pytest.mark.parametrize(
    "value, identifier_type, identifier",
    [
        ("oin:00000099000000001000", IdentifierType.OIN, "00000099000000001000"),
        ("ura:12345678", IdentifierType.URA, "12345678"),
        ("ura:123", IdentifierType.URA, "00000123"),
        ("kvk:12345678", IdentifierType.KVK, "12345678"),
    ],
)
def test_should_parse_each_type(value: str, identifier_type: IdentifierType, identifier: str) -> None:
    external_id = ExternalId(value)

    assert external_id.type == identifier_type
    assert external_id.identifier == identifier
    assert external_id == f"{identifier_type}:{identifier}"
    assert external_id.value == f"{identifier_type}:{identifier}"


@pytest.mark.parametrize(
    "value, message",
    [
        ("00000099000000001000", "Expected <type>:<identifier>"),
        ("abc:12345678", "Unknown external id type 'abc'"),
        ("OIN:00000099000000001000", "Unknown external id type 'OIN'"),
        ("oin:12345678", "Invalid OIN"),
        ("oin:٠٠٠٠٠٠٩٩٠٠٠٠٠٠٠٠١٠٠٠", "ASCII digits only"),
        ("ura:", "Invalid URA number"),
        ("ura:123456789", "Invalid URA number"),
        ("ura:١٢٣", "Invalid URA number"),
        ("kvk:1234567", "Invalid KVK number"),
        ("kvk:1234567a", "Invalid KVK number"),
    ],
)
def test_should_reject_invalid_values(value: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ExternalId(value)


@pytest.mark.parametrize("value", [None, 12345678])
def test_should_reject_non_strings(value: Any) -> None:
    with pytest.raises(TypeError):
        ExternalId(value)


@pytest.mark.parametrize(
    "value, default_type, expected",
    [
        ("00000099000000001000", IdentifierType.OIN, "oin:00000099000000001000"),
        ("90000106", IdentifierType.URA, "ura:90000106"),
        ("kvk:12345678", IdentifierType.URA, "kvk:12345678"),
    ],
)
def test_with_default_type_should_only_type_bare_values(
    value: str, default_type: IdentifierType, expected: str
) -> None:
    assert ExternalId.with_default_type(value, default_type) == expected


def test_with_default_type_should_still_validate() -> None:
    with pytest.raises(ValueError, match="Invalid OIN"):
        ExternalId.with_default_type("90000106", IdentifierType.OIN)
