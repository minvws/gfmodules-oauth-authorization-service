import logging
from typing import Tuple

from app.config import ConfigOIN
from app.models.oin import OinNumber
from app.models.ura import UraNumber

logger = logging.getLogger(__name__)


# Mock mapping: OIN value -> (UraNumber, scope)
_MOCK_OIN_MAP: dict[str, Tuple[UraNumber, str]] = {
    "00000001000000000001": (UraNumber("00000001"), "system"),
    "00000002000000000002": (UraNumber("00000002"), "read"),
    "00000009111122220000": (UraNumber("90000909"), "foo bar"),
}


class OinService:
    def __init__(self, config: ConfigOIN) -> None:
        self.config = config

    def find_oin(
        self,
        oin: OinNumber,
    ) -> Tuple[UraNumber, str] | None:
        """
        Find scope / ura number based on OIN number.
        Returns a (UraNumber, scope) tuple, or None if not found.
        """
        entry = _MOCK_OIN_MAP.get(oin.value)
        if entry is None:
            logger.debug("OIN %s not found in mock map", oin)
            return None

        ura_number, scope = entry
        logger.debug("OIN %s resolved to URA %s with scope '%s'", oin, ura_number, scope)
        return ura_number, scope
