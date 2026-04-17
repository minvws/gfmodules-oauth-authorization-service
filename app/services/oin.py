import logging
import warnings

import requests
from fastapi import Request

from app.config import ConfigOIN
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.models.oin import Oin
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
        oin: Oin,
        source_id: str | None = None,
    ) -> UraNumber | None:
        """
        Find ura number based on OIN and source.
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

        logger.debug("No source-id entry found for OIN %s/%s", oin, source_id)
        return None

    def validate_refresh_oin(
        self,
        request: Request,
        refresh_token_entry: OAuthRefreshTokenEntity,
    ) -> None:
        """
        Deprecated: refresh validation now relies on mTLS certificate thumbprint matching.

        Validates OIN for a refresh token request.
        Raises OinValidationError on any validation failure.
        """
        warnings.warn(
            "OinService.validate_refresh_oin is deprecated; refresh validation now uses certificate thumbprint matching.",
            DeprecationWarning,
            stacklevel=2,
        )

        if not self.oin_enabled:
            return  # OIN validation is disabled, skip checks

        (is_oin_cert, oin) = self.ca_service.is_oin_certificate(request)
        if not is_oin_cert:
            logger.error("failed to extract OIN certificate from request.")
            raise OinValidationError("Failed to extract OIN certificate from request.")
        if not isinstance(oin, Oin):
            logger.error("invalid OIN extracted from certificate: %r", oin)
            raise OinValidationError("Failed to extract valid OIN from certificate.")

        stored_claims = refresh_token_entry.extra_claims
        source_id_stored = stored_claims.get("source_id")
        if self.find_oin(oin, source_id_stored) is None:
            logger.error("OIN %r is inactive.", str(oin))
            raise OinValidationError("The OIN is inactive.")

        oin_stored = stored_claims.get("oin")
        if oin_stored is None:
            logger.error("OIN not found in stored claims.")
            raise OinValidationError("OIN not found in stored claims.")
        if oin_stored != str(oin):
            logger.error(
                "OIN mismatch during refresh: cert %r, stored %r",
                str(oin),
                oin_stored,
            )
            raise OinValidationError("OIN mismatch.")
