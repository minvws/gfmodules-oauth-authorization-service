import logging
from dataclasses import dataclass

from fastapi import Request

from app.config import ConfigOAuth
from app.logging.events import Log
from app.models.oin import Oin
from app.mtls import generate_fingerprint
from app.oauth_exceptions import OAuthInvalidClientError
from app.services.ca import CaService

logger = logging.getLogger(__name__)


SSL_CLIENT_CERT_HEADER_NAME = "x-forwarded-tls-client-cert"


@dataclass(frozen=True)
class ClientCertificateInfo:
    fingerprint: str
    cert_pem: str
    common_name: str
    oin: Oin


class ClientCertificateService:
    def __init__(
        self,
        oauth_config: ConfigOAuth,
        ca_service: CaService,
    ) -> None:
        self.config = oauth_config
        self.ca_service = ca_service

    def resolve(self, request: Request) -> ClientCertificateInfo:
        certs_header = request.headers.get(SSL_CLIENT_CERT_HEADER_NAME)
        if certs_header is None:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "missing client certificate in header",
                error_reason="missing_client_certificate",
            )
            raise OAuthInvalidClientError("Missing client certificate")

        pem_certs = self.ca_service.get_pem_from_cert(certs_header)
        x509_certs = self.ca_service.get_x509_from_pem(pem_certs)

        if not x509_certs:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "could not parse client certificate",
                error_reason="certificate_parse_failed",
            )
            raise OAuthInvalidClientError("Invalid server certificate")

        leaf = x509_certs[0]

        valid_server_cert = self.ca_service.is_server_certificate(x509_certs)
        if not valid_server_cert:
            # Certificate presented but its issuing CA is not in the trust store.
            Log.event(
                logger,
                Log.AUTH_CA_NOT_KNOWN,
                "client certificate issuing CA is not trusted",
                cert_issuer_dn=self.ca_service.get_issuer_dn(leaf),
                cert_subject_dn=self.ca_service.get_subject_dn(leaf),
            )
            raise OAuthInvalidClientError("Invalid server certificate")

        cert_pem = pem_certs[0]
        fingerprint = generate_fingerprint(cert_pem.encode("ascii"))
        oin = self.ca_service.get_oin(leaf)
        if oin is None:
            # OIN (serialNumber) is missing or malformed in the certificate.
            Log.event(
                logger,
                Log.OIN_VALIDATION_FAILED,
                "OIN could not be extracted from certificate",
                oin_value_presented=self.ca_service.get_serial_number(leaf),
            )
            raise OAuthInvalidClientError("Invalid server certificate")

        common_name = self.ca_service.get_common_name(leaf)
        if common_name is None:
            Log.event(
                logger,
                Log.AUTH_INVALID_REQUEST,
                "Failed to extract CN from certificate",
                error_reason="common_name_extraction_failed",
            )
            raise OAuthInvalidClientError("Invalid server certificate")

        return ClientCertificateInfo(fingerprint=fingerprint, cert_pem=cert_pem, oin=oin, common_name=common_name)
