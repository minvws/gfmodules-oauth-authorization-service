import logging
from typing import Dict

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.models.registration_result import RegistrationResult
from app.oauth_exceptions import OAuthServerError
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

    def resolve(
        self,
        organization_id: str,
        client_organization_id: Oin,
        client_common_name: str,
        token_request_context: Dict[str, str],
    ) -> RegistrationResult:
        """
        Find registration based on parameters from a client organization with id from the main.
        in case of NVI, this can be an UraNumber. And OIN for PRS.
        """
        logger.debug(
            "looking up for client (OIN= %s, common_name = %s) with context: %r",
            client_organization_id,
            client_common_name,
            token_request_context,
        )

        body = {
            "client_organization_id": client_organization_id,
            "client_common_name": client_common_name,
            "organization_id": organization_id,
        }
        body.update(token_request_context)
        r = self._http_service.do_request(
            method="POST",
            sub_route=self.config.subroute,
            data=body,
        )
        r.raise_for_status()

        data = r.json()
        valid_data = "scopes" in data and "organization_name" in data
        if not valid_data:
            logger.debug(
                "invalid response from ManagementApi url=%s",
                self._http_service._endpoint,
            )
            raise OAuthServerError("Unable to process current request")

        return RegistrationResult(
            allowed_scopes=data["scopes"].split(" "),
            organization_name=data["organization_name"],
        )
