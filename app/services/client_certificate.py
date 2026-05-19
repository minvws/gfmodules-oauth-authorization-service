import logging
from dataclasses import dataclass
from typing import Literal

from fastapi import Request

from app.config import ConfigOAuth
from app.logging.events import Log
from app.models.oin import Oin
from app.mtls import generate_fingerprint
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.ca import CaService

logger = logging.getLogger(__name__)

ClientCertificateType = Literal["oin", "uzi", "ldn"]


@dataclass(frozen=True)
class ClientCertificateInfo:
    cert_type: ClientCertificateType
    fingerprint: str
    cert_pem: str
    oin: Oin | None = None


class ClientCertificateService:
    def __init__(self, oauth_config: ConfigOAuth, ca_service: CaService, management_api_enabled: bool = True) -> None:
        self.config = oauth_config
        self.ca_service = ca_service
        self.management_api_enabled = management_api_enabled

    def resolve(self, request: Request) -> ClientCertificateInfo:
        oin_match = False
        oin = None
        if self.management_api_enabled:
            oin_match, oin = self.ca_service.is_oin_certificate(request)

        cert_type: ClientCertificateType | None = None
        if oin_match:
            cert_type = "oin"
        elif self.config.ldn_uzi_enabled and self.ca_service.is_uzi_server_certificate(request):
            cert_type = "uzi"
        elif self.config.ldn_uzi_enabled and self.ca_service.is_ldn_server_certificate(request):
            cert_type = "ldn"

        if cert_type is None:
            Log.event(
                logger,
                Log.AUTH_CA_NOT_KNOWN,
                "unknown client certificate authority",
            )
            raise OAuthInvalidClientError("Unknown client certificate authority.")

        certs = self.ca_service.get_pem_from_request(request)
        if not certs:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "failed to extract client certificate from request",
            )
            raise OAuthInvalidClientError("Failed to extract client certificate from request.")

        cert_pem = certs[0]
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))

        return ClientCertificateInfo(
            cert_type=cert_type,
            fingerprint=fingerprint,
            cert_pem=cert_pem,
            oin=oin,
        )
