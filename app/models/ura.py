from typing import Any


class UraNumber:
    """
    Representation of a URA Number, where it can adhere to the requirements
    of that number.
    See: https://www.zorgcsp.nl/documents/10-01-2025%20RK1%20CPS%20UZI-register%20V11.9%20NL.pdf
    """

    def __init__(self, value: Any) -> None:
        if not isinstance(value, (int, str)):
            raise ValueError(f"URA number must be a string or integer, got {type(value).__name__}")

        if isinstance(value, int) and value < 0:
            raise ValueError("URA number must be a positive integer")

        str_value = str(value)

        if not str_value.isdigit():
            raise ValueError("URA number must contain digits only")

        if len(str_value) > 8:
            raise ValueError(f"URA number must be 8 digits or less, got {len(str_value)}")

        self.value = str_value.zfill(8)

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"UraNumber({self.value})"

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, UraNumber):
            return self.value == other.value
        return False

    def __hash__(self) -> int:
        return hash(self.value)
