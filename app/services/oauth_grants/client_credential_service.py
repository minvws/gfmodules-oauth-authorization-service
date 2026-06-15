import logging
from abc import ABC, abstractmethod
from typing import Any

from fastapi import Request

from app.models.token_grants import NviTokenResult, PrsTokenResult

logger = logging.getLogger(__name__)

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class ClientCredentialsService(ABC):
    @abstractmethod
    def process(self, request: Request, *args: Any, **kwargs: Any) -> NviTokenResult | PrsTokenResult:
        pass
