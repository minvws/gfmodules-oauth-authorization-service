from abc import ABC, abstractmethod
from typing import Any

from app.models.management_api.responses import NviResponse, PrsResponse, ResponseBase
from app.models.oin import Oin


class ManagementApiService(ABC):
    @abstractmethod
    def resolve(self, oin: Oin, *args: Any, **kwargs: Any) -> ResponseBase | NviResponse | PrsResponse | None:
        pass
