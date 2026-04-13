import logging
from typing import List, Tuple

from fastapi import Request

from app.config import ConfigOIN
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.models.oin import OinNumber
from app.models.ura import UraNumber
from app.services.ca import CaService

logger = logging.getLogger(__name__)


# Mock mapping: OIN value -> (UraNumber)
_MOCK_OIN_MAP: dict[str, List[Tuple[UraNumber, str]]] = {
    "00000001000000000001": [(UraNumber("00000001"), "foo")],
    "00000002000000000002": [(UraNumber("00000002"), "bar")],
    "00000009111122220000": [(UraNumber("90000555"), "my-source"), (UraNumber("90000666"), "second-source")],
}


class OinValidationError(Exception):
    pass


class OinService:
    def __init__(self, config: ConfigOIN, ca_service: CaService, oin_enabled: bool = False) -> None:
        self.config = config
        self.ca_service = ca_service
        self.oin_enabled = oin_enabled

    def find_oin(
        self,
        oin: OinNumber,
        source_id: str | None = None,
    ) -> UraNumber | None:
        """
        Find ura number based on OIN number and source.
        Returns a UraNumber, or None if not found.
        """
        entries = _MOCK_OIN_MAP.get(oin.value)
        if entries is None:
            logger.debug("OIN %s not found in mock map", oin)
            return None

        for entry in entries:
            ura_number, entry_source_id = entry
            if source_id is None or source_id == entry_source_id:
                logger.debug("OIN %s/%s resolved to URA %s", oin, source_id, ura_number)
                return ura_number

        logger.debug("No source-id entry found for OIN number %s/%s", oin, source_id)
        return None

    def validate_refresh_oin(
        self,
        request: Request,
        refresh_token_entry: OAuthRefreshTokenEntity,
    ) -> dict[str, str] | None:
        """
        Validates OIN for a refresh token request.
        Returns extra_claims dict if OIN is enabled and valid, None if OIN is disabled.
        Raises OinValidationError on any validation failure.
        """
        if not self.oin_enabled:
            return None

        (is_oin_cert, oin_number) = self.ca_service.is_oin_certificate(request)
        if not is_oin_cert:
            logger.error("failed to extract OIN certificate from request.")
            raise OinValidationError("Failed to extract OIN certificate from request.")
        if not isinstance(oin_number, OinNumber):
            logger.error("invalid OIN number extracted from certificate: %r", oin_number)
            raise OinValidationError("Failed to extract valid OIN number from certificate.")

        if self.find_oin(oin_number) is None:
            logger.error("OIN %r is inactive.", oin_number)
            raise OinValidationError("The OIN is inactive.")

        if refresh_token_entry.oin_number != str(oin_number):
            logger.error(
                "OIN mismatch during refresh: cert %r, stored %r",
                oin_number,
                refresh_token_entry.oin_number,
            )
            raise OinValidationError("OIN mismatch.")

        return {
            "oin": refresh_token_entry.oin_number or "",
            "ura": refresh_token_entry.ura_number,
            "source_id": refresh_token_entry.source_id or "",
            "authorized_role": "authorized_role",  # @TODO: needs to be implemented correctly
        }
