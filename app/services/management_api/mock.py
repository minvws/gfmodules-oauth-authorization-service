import logging

from app.config import ConfigManagementApi
from app.models.management_api.responses import ResponseBase
from app.models.oin import Oin
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)


class MockManagementApi(ManagementApiService):
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config

    def resolve(self, oin: Oin, common_name: str, mandate_id: str) -> ResponseBase:
        logger.debug(
            "looking up OIN %s (common_name=%r, mandate_id=%r) in Mock server",
            oin,
            common_name,
            mandate_id,
        )

        return ResponseBase(scopes=self.config.mock_scopes or [])
