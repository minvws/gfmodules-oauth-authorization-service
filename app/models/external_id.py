import re
from enum import StrEnum
from typing import Any, Self

from pydantic.annotated_handlers import GetCoreSchemaHandler
from pydantic_core import core_schema

from app.models.oin import Oin

# ASCII only: ``\d`` would also accept other Unicode decimal digits.
_URA_PATTERN = re.compile(r"^[0-9]{1,8}$", re.ASCII)
_KVK_PATTERN = re.compile(r"^[0-9]{8}$", re.ASCII)


class IdentifierType(StrEnum):
    OIN = "oin"
    URA = "ura"
    KVK = "kvk"


def _normalize(identifier_type: IdentifierType, identifier: str) -> str:
    match identifier_type:
        case IdentifierType.OIN:
            return Oin.validate(identifier)
        case IdentifierType.URA:
            if not _URA_PATTERN.match(identifier):
                raise ValueError(f"Invalid URA number {identifier!r}. Expected 8 digits or less.")
            return identifier.zfill(8)
        case IdentifierType.KVK:
            if not _KVK_PATTERN.match(identifier):
                raise ValueError(f"Invalid KVK number {identifier!r}. Expected 8 digits.")
            return identifier


class ExternalId(str):
    """
    Organization identifier that carries its type as a prefix: `<type>:<identifier>`, for example
    `oin:00000099000000001000`, `ura:12345678` or `kvk:12345678`.

    The string value is the normalized form: a URA number shorter than 8 digits is left-padded with zeros.
    """

    type: IdentifierType
    identifier: str

    def __new__(cls, value: Any) -> Self:
        if not isinstance(value, str):
            raise TypeError(f"External id must be a string, got {type(value).__name__}")

        prefix, separator, identifier = value.partition(":")
        if not separator:
            raise ValueError(f"Invalid external id {value!r}. Expected <type>:<identifier>")

        try:
            identifier_type = IdentifierType(prefix)
        except ValueError:
            allowed = ", ".join(IdentifierType)
            raise ValueError(f"Unknown external id type {prefix!r}. Expected one of: {allowed}") from None

        normalized = _normalize(identifier_type, identifier)
        instance = super().__new__(cls, f"{identifier_type}:{normalized}")
        instance.type = identifier_type
        instance.identifier = normalized
        return instance

    @classmethod
    def with_default_type(cls, value: Any, default_type: IdentifierType) -> Self:
        """
        Parses the value, treating a value without a type prefix as an identifier of the default type.
        """
        if isinstance(value, str) and ":" not in value:
            value = f"{default_type}:{value}"
        return cls(value)

    @property
    def value(self) -> str:
        return str(self)

    def __repr__(self) -> str:
        return f"ExternalId({self})"

    @classmethod
    def validate_pydantic(cls, value: Any, info: core_schema.ValidationInfo) -> Self:
        return value if isinstance(value, cls) else cls(value)

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type: Any, handler: GetCoreSchemaHandler) -> core_schema.CoreSchema:
        return core_schema.with_info_after_validator_function(cls.validate_pydantic, handler(str))
