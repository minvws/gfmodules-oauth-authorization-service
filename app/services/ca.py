import logging
import os
from typing import List

from fastapi import Request
from OpenSSL import crypto

from app.config import ConfigOAuth

SSL_CLIENT_CERT_HEADER_NAME = "x-forwarded-tls-client-cert"

logger = logging.getLogger(__name__)


class CaService:
    """
    Service for handling CA certificate verification.
    """

    def __init__(self, config: ConfigOAuth) -> None:
        if not os.path.isfile(config.uzi_ca_cert):
            raise ValueError(f"CA certificate file not found: {config.uzi_ca_cert}")
        self._uzi_store = crypto.X509Store()
        self._uzi_store.load_locations(cafile=config.uzi_ca_cert)

        if not os.path.isfile(config.ldn_ca_cert):
            raise ValueError(f"CA certificate file not found: {config.ldn_ca_cert}")
        self._ldn_store = crypto.X509Store()
        self._ldn_store.load_locations(cafile=config.ldn_ca_cert)

    def is_uzi_server_certificate(self, request: Request) -> bool:
        """
        Determines if the server certificate is an UZI certificate signed by the UZI CA.
        """
        return self._is_server_certificate(request, self._uzi_store)

    def is_ldn_server_certificate(self, request: Request) -> bool:
        """
        Determines if the server certificate is an LDN certificate signed by the LDN CA.
        """
        return self._is_server_certificate(request, self._ldn_store)

    def _is_server_certificate(self, request: Request, store: crypto.X509Store) -> bool:
        certs = self.get_pem_from_request(request)
        if not certs:
            return False

        x509_certs = [
            crypto.load_certificate(crypto.FILETYPE_PEM, (cert_pem or "").encode("ascii")) for cert_pem in certs
        ]
        ctx = crypto.X509StoreContext(store, x509_certs[0], x509_certs[1:])
        try:
            ctx.verify_certificate()
            return True
        except Exception:
            return False

    @staticmethod
    def get_pem_from_request(request: Request) -> List[str]:
        """
        Extracts and returns the PEM-encoded client certificate from the request headers.
        """
        if SSL_CLIENT_CERT_HEADER_NAME not in request.headers or not request.headers.get(SSL_CLIENT_CERT_HEADER_NAME):
            logger.debug("Client certificate not found or verification failed.")
            return []

        certs = request.headers.get(SSL_CLIENT_CERT_HEADER_NAME, "").split(",")
        return [CaService.fixup_cert_headers_and_footers(cert) for cert in certs]

    @staticmethod
    def fixup_cert_headers_and_footers(cert: str) -> str:
        # Add PEM headers/footers if missing
        if not cert.startswith("-----BEGIN CERTIFICATE-----"):
            cert = "-----BEGIN CERTIFICATE-----\n" + cert + "\n-----END CERTIFICATE-----"

        # If we are by any chance missing newlines after/before the headers, add them
        if not cert.startswith("-----BEGIN CERTIFICATE-----\n"):
            cert = cert.replace("-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\n")
            cert = cert.replace("-----END CERTIFICATE-----", "\n-----END CERTIFICATE-----")
        return cert
