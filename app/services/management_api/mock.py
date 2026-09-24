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
        organization_id: Oin,
        client_id: UUID,
        client_organization_id: Oin,
        client_common_name: str,
        token_request_context: Dict[str, str],
    ) -> RegistrationResult:
        logger.debug(
            "looking up for client (OIN= %s, common_name = %s) organization_id = %s client_id = %s in Mock server",
            client_organization_id,
            client_common_name,
            organization_id,
            client_id,
        )
        return RegistrationResult(
            allowed_scopes=self.config.mock_scopes if self.config.mock_scopes else [],
            organization_name="mock-name",
        )
