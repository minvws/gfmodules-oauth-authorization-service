import logging
from typing import Any

from app.config import ConfigManagementApi
from app.models.management_api.responses import ResponseBase
from app.models.oin import Oin
from app.services.management_api.api import ManagementApiService

logger = logging.getLogger(__name__)


class MockManagementApi(ManagementApiService):
    def __init__(self, config: ConfigManagementApi) -> None:
        self.config = config

    def resolve(self, oin: Oin, *args: Any, **kwargs: Any) -> ResponseBase:
        logger.debug(
            "looking up OIN %s (common_name=%r, mandate_id=%r) in Mock server",
            oin,
            kwargs.get("common_name"),
            kwargs.get("org_oin") or kwargs.get("org_ura"),
        )

        return ResponseBase(scopes=self.config.mock_scopes or [])
