import logging

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.services.http import HttpService
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)


class PRSManagementApi(ManagementApiService):
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config
        self._http_service = HttpService(
            endpoint=config.base_url,
            mtls_cert=config.client_cert,
            mtls_key=config.client_key,
            verify_ca=config.verify_ca,
            timeout=config.timeout_seconds,
        )

    def resolve(
        self,
        oin: Oin,
        common_name: str,
        mandate_id: str,
    ) -> str | None:
        """
        Find ura number based on OIN and source.
        Returns a UraNumber, or None if not found.
        """
        logger.debug(
            "looking up OIN %s (common_name=%r, mandate_id=%r) in OIN registry",
            oin,
            common_name,
            mandate_id,
        )
        if not self.config.enabled:
            return None

        body = {"oin": oin.value, "common_name": common_name, "mandate_id": mandate_id}
        r = self._http_service.do_request(
            method="POST",
            sub_route=self.config.subroute,
            data=body,
        )
        if r.status_code > 400:
            return None

        entries = r.json()
        if entries is None:
            logger.debug("OIN %s not found in management API", oin)
            return None

        return str(entries)
