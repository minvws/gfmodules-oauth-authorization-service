import logging

import requests

from app.config import ConfigOIN
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.logging.events import Log
from app.models.oin import Oin
from app.models.ura import UraNumber
from app.oauth_exceptions import OinValidationError
from app.services.ca import CaService
from app.services.client_certificate import ClientCertificateInfo

logger = logging.getLogger(__name__)


class OinService:
    def __init__(self, config: ConfigOIN, ca_service: CaService, oin_enabled: bool = True) -> None:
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
        logger.debug("looking up OIN %s (source_id=%r) in OIN registry", oin, source_id)
        if not self.oin_enabled:
            return None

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
                status = entry.get("status", None)
                if status is None or status == "active":
                    return UraNumber(entry["ura_number"])

        logger.debug("No source-id entry found for OIN %s/%s", oin, source_id)
        return None

    def validate_refresh_oin(
        self,
        cert_info: ClientCertificateInfo,
        refresh_token_entry: OAuthRefreshTokenEntity,
    ) -> None:
        """
        Validates OIN for a refresh token request.
        Raises OinValidationError on any validation failure.
        """
        if not self.oin_enabled:
            return

        oin = cert_info.oin
        if not isinstance(oin, Oin):
            Log.event(
                logger,
                Log.OIN_VALIDATION_FAILED,
                "invalid OIN extracted from certificate",
            )
            raise OinValidationError("Failed to extract valid OIN from certificate.")

        stored_claims = refresh_token_entry.extra_claims
        source_id_stored = stored_claims.get("source_id")
        if self.find_oin(oin, source_id_stored) is None:
            Log.event(
                logger,
                Log.OIN_VALIDATION_FAILED,
                "OIN inactive during refresh",
                source_identifier=source_id_stored,
            )
            raise OinValidationError("The OIN is inactive.")

        oin_stored = stored_claims.get("oin")
        if oin_stored is None:
            Log.event(
                logger,
                Log.OIN_VALIDATION_FAILED,
                "OIN not found in stored claims",
            )
            raise OinValidationError("OIN not found in stored claims.")
        if oin_stored != str(oin):
            Log.event(
                logger,
                Log.OIN_VALIDATION_FAILED,
                "OIN mismatch during refresh",
            )
            raise OinValidationError("OIN mismatch.")
