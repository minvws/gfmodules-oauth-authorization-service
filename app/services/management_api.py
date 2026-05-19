import logging

from app.config import ConfigManagementApi
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.logging.events import Log
from app.models.oin import Oin
from app.models.ura import UraNumber
from app.oauth_exceptions import OinValidationError
from app.services.client_certificate import ClientCertificateInfo
from app.services.http import HttpService

logger = logging.getLogger(__name__)


class ManagementApiService:
    def __init__(self, config: ConfigManagementApi, oin_enabled: bool = True) -> None:
        self.config = config
        self.oin_enabled = oin_enabled
        self._http_service = HttpService(
            endpoint=config.base_url,
            mtls_cert=config.client_cert,
            mtls_key=config.client_key,
            verify_ca=config.verify_ca,
            timeout=config.timeout_seconds,
        )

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

        params = {
            "oin": str(oin),
            "status": "active",
        }
        if source_id is not None:
            params["source_id"] = source_id
        r = self._http_service.do_request(
            method="GET",
            sub_route="/healthcare-providers",
            params=params,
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
