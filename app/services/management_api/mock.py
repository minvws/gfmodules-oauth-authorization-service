import logging
from uuid import UUID

from app.config import ConfigManagementApi
from app.models.external_id import ExternalId
from app.models.registration_result import RegistrationResult
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)


class MockManagementApi(ManagementApiService):
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config

    def health_error(self) -> str | None:
        logger.debug("MockManagementApi is healthy")
        return None

    def resolve(
        self,
        organization_external_id: ExternalId,
        client_id: UUID,
        certificate_organization_identifier: ExternalId,
        client_domains: list[str],
        token_request_context: dict[str, str],
    ) -> RegistrationResult:
        logger.debug(
            "looking up for client (organization identifier = %s, domains = %r) organization_external_id = %s client_id = %s in Mock server",
            certificate_organization_identifier,
            client_domains,
            organization_external_id,
            client_id,
        )
        return RegistrationResult(
            allowed_scopes=self.config.mock_scopes if self.config.mock_scopes else [],
            organization_name="mock-name",
            matched_domain=client_domains[0] if client_domains else "",
        )
