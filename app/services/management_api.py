import logging

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.models.ura import UraNumber
from app.services.http import HttpService

logger = logging.getLogger(__name__)


class ManagementApiService:
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config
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
        if not self.config.enabled:
            return None

        params = {
            "oin": str(oin),
            "status": "active",
        }
        if source_id is not None:
            params["source_id"] = source_id
        r = self._http_service.do_request(
            method="GET",
            sub_route="healthcare-providers",
            params=params,
        )
        r.raise_for_status()

        entries = r.json()
        if entries is None:
            logger.debug("OIN %s not found in management API", oin)
            return None

        for entry in entries:
            if source_id is None or source_id == entry["source_id"]:
                logger.debug("OIN %s/%s resolved to URA %s", oin, source_id, entry["ura_number"])
                return UraNumber(entry["ura_number"])

        logger.debug("No source-id entry found for OIN %s/%s", oin, source_id)
        return None
