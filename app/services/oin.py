import logging

import requests
from fastapi import Request

from app.config import ConfigOIN
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.models.oin import OinNumber
from app.models.token_grants import ExtraClaims
from app.models.ura import UraNumber
from app.oauth_exceptions import OinValidationError
from app.services.ca import CaService

logger = logging.getLogger(__name__)

class OinService:
    def __init__(self, config: ConfigOIN, ca_service: CaService, oin_enabled: bool = False) -> None:
        self.config = config
        self.ca_service = ca_service
        self.oin_enabled = oin_enabled
        self.oin_base_url = config.base_url
        self.oin_cert = (config.client_cert, config.client_key) if config.client_cert and config.client_key else None

    def find_oin(
        self,
        oin: OinNumber,
        source_id: str | None = None,
    ) -> UraNumber | None:
        """
        Find ura number based on OIN number and source.
        Returns a UraNumber, or None if not found.
        """
        r = requests.get(
            f"{self.oin_base_url}/healthcare-providers",
            params={"oin": str(oin), "source_id": source_id} if source_id else {"oin": str(oin)},
            timeout=5,
            cert=self.oin_cert,
        )
        r.raise_for_status()

        entries = r.json()
        if entries is None:
            logger.debug("OIN %s not found in oin database", oin)
            return None

        for entry in entries:
            if source_id is None or source_id == entry["source_id"]:
                logger.debug("OIN %s/%s resolved to URA %s", oin, source_id, entry["ura_number"])
                return UraNumber(entry["ura_number"])

        logger.debug("No source-id entry found for OIN number %s/%s", oin, source_id)
        return None

    def validate_refresh_oin(
        self,
        request: Request,
        refresh_token_entry: OAuthRefreshTokenEntity,
    ) -> ExtraClaims | None:
        """
        Validates OIN for a refresh token request.
        Returns ExtraClaims class if OIN is enabled and valid, None if OIN is disabled.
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

        stored_claims = refresh_token_entry.extra_claims or {}
        if stored_claims.get("oin_number") != str(oin_number):
            logger.error(
                "OIN mismatch during refresh: cert %r, stored %r",
                oin_number,
                stored_claims.get("oin_number"),
            )
            raise OinValidationError("OIN mismatch.")

        return ExtraClaims(
            oin_number=oin_number,
            ura_number=UraNumber(refresh_token_entry.ura_number),
            source_id=stored_claims.get("source_id") or "",
            authorized_role=stored_claims.get("authorized_role")
            or "authorized_role",  # @TODO: needs to be implemented correctly
        )
