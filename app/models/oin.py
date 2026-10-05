import re
from typing import Any, Self

from pydantic import computed_field
from pydantic.annotated_handlers import GetCoreSchemaHandler
from pydantic_core import core_schema

# An OIN is always 20 characters:
#   prefix (8 digits) + mainnumber (8 or 9 alphanumeric) + suffix (4 or 3 zeros)
# ASCII only: ``\d`` and ``str.isdigit`` would also accept other Unicode decimal digits.
_OIN_PATTERN = re.compile(r"^[0-9]{8}(?:[A-Za-z0-9]{8}0{4}|[A-Za-z0-9]{9}0{3})$", re.ASCII)


class Oin(str):
    """
    Value object representing a Dutch OIN (Organisatie Identificatie nummer).

    An OIN is exactly 20 positions long (matching the PKIoverheid certificate
    subject serial number field) and consists of three parts:

      - Prefix       (8 positions): digits identifying the issuing authority / register.
      - mainnumber  (8 or 9 positions): identifying number from the register.
        Can be alphanumeric depending on the register used.
        When the source is a KvK number the mainnumber is 8 positions.
      - Suffix       (3 or 4 positions, always zeros):
          - "0000" when the mainnumber is 8 positions.
          - "000"  when the mainnumber is 9 positions.

    https://gitdocumentatie.logius.nl/publicatie/dk/oin/3.0.0/#samenstelling-oin
    """

    PREFIX_LENGTH = 8
    TOTAL_LENGTH = 20

    _LONG_SUFFIX = "0000"  # used when mainnumber is 8 digits
    _SHORT_SUFFIX = "000"  # used when mainnumber is 9 digits

    def __new__(cls, value: str) -> Self:
        cls.validate(value)
        return super().__new__(cls, value)

    @classmethod
    def validate(cls, value: Any) -> str:
        if not isinstance(value, (int, str)):
            raise TypeError(f"OIN must be a string or integer, got {type(value).__name__}")

        if isinstance(value, int) and value < 0:
            raise ValueError("OIN must be a positive integer")

        str_value = str(value)

        if not (str_value.isascii() and str_value.isdigit()):
            raise ValueError("OIN must contain ASCII digits only")

        if not _OIN_PATTERN.match(str_value):
            raise ValueError(
                f"Invalid OIN {str_value!r}. "
                f"Expected {cls.TOTAL_LENGTH} characters structured as "
                f"8 digit prefix + 8/9 alphanumeric mainnumber + 4/3 trailing zeros."
            )
        return str_value

    @classmethod
    def validate_pydantic(cls, value: Any, info: core_schema.ValidationInfo) -> Self:
        return cls(value)

    @classmethod
    def __get_pydantic_core_schema__(cls, source_type: Any, handler: GetCoreSchemaHandler) -> core_schema.CoreSchema:
        return core_schema.with_info_after_validator_function(cls.validate_pydantic, handler(str))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def prefix(self) -> str:
        return self[: self.PREFIX_LENGTH]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def number(self) -> str:
        return self[self.PREFIX_LENGTH :]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def value(self) -> str:
        return self

    def __repr__(self) -> str:
        return f"Oin({self.prefix}, {self.number})"
