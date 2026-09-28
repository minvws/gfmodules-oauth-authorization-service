import logging
from typing import Dict
from uuid import UUID

from app.config import ConfigManagementApi
from app.models.oin import Oin
from app.models.registration_result import RegistrationResult
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)


class MockManagementApi(ManagementApiService):
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config

    def is_healthy(self) -> bool:
        logger.debug("MockManagementApi is healthy")
        return True

    def resolve(
        self,
        organization_external_id: Oin,
        client_id: UUID,
        certificate_organization_identifier: Oin,
        client_common_name: str,
        token_request_context: Dict[str, str],
    ) -> RegistrationResult:
        logger.debug(
            "looking up for client (OIN= %s, common_name = %s) organization_external_id = %s client_id = %s "
            "in Mock server",
            certificate_organization_identifier,
            client_common_name,
            organization_external_id,
            client_id,
        )
        return RegistrationResult(
            allowed_scopes=self.config.mock_scopes if self.config.mock_scopes else [],
            organization_name="mock-name",
        )
