import logging
import os
from typing import List
from urllib.parse import unquote

import OpenSSL
from OpenSSL import crypto
from OpenSSL.crypto import X509, X509Name, X509Store

from app.config import ConfigOAuth
from app.models.oin import Oin

SSL_CLIENT_CERT_HEADER_NAME = "x-forwarded-tls-client-cert"

logger = logging.getLogger(__name__)


class CaService:
    """
    Service for handling CA certificate verification.
    """

    def __init__(self, config: ConfigOAuth) -> None:
        if not os.path.exists(config.oin_ca_cert):
            raise ValueError(f"CA certificate file not found: {config.oin_ca_cert}")
        self._oin_store = X509Store()
        self._oin_store.load_locations(cafile=config.oin_ca_cert)

    def is_server_certificate(self, x509_certs: List[X509]) -> bool:
        """
        Verifies the client certificate against the provided CA store.
        """
        if not x509_certs:
            logger.debug("client certificate not found or verification failed.")
            return False

        leaf, *chain = x509_certs
        ctx = crypto.X509StoreContext(self._oin_store, leaf, chain)
        try:
            ctx.verify_certificate()
            return True
        except crypto.X509StoreContextError:
            return False
        except Exception:
            logger.exception("unexpected error during certificate verification.")
            return False

    @staticmethod
    def get_oin(leaf: X509) -> Oin | None:
        # Fetch serialNumber from components
        subject = leaf.get_subject()
        serial = None
        for key, value in subject.get_components():
            if key == b"serialNumber":
                serial = value.decode("ascii")
                break

        # Check if serial is 20 chars long, and contains only numbers
        if serial is None or len(serial) != 20 or not str(serial).isdigit():
            logger.debug("serial number %r is not a valid OIN", serial)
            return None

        return Oin(serial)

    @staticmethod
    def get_serial_number(leaf: X509) -> str | None:
        """Return the raw serialNumber from the certificate subject, if present.

        Unlike :meth:`get_oin` this does not validate the value, so it can be
        used to report the OIN value that was actually presented.
        """
        for key, value in leaf.get_subject().get_components():
            if key == b"serialNumber":
                return value.decode("ascii", "replace")
        return None

    @staticmethod
    def _format_dn(name: X509Name) -> str:
        return ",".join(
            f"{key.decode('ascii', 'replace')}={value.decode('utf-8', 'replace')}"
            for key, value in name.get_components()
        )

    @staticmethod
    def get_issuer_dn(leaf: X509) -> str:
        return CaService._format_dn(leaf.get_issuer())

    @staticmethod
    def get_subject_dn(leaf: X509) -> str:
        return CaService._format_dn(leaf.get_subject())

    @staticmethod
    def get_common_name(leaf: X509) -> str | None:
        subject = leaf.get_subject()
        serial = None
        for key, value in subject.get_components():
            if key == b"CN":
                serial = value.decode("ascii")

        return serial

    @staticmethod
    def get_pem_from_cert(cert: str) -> List[str]:
        """
        Extracts and returns the PEM-encoded client certificate from the cert
        """
        certs = unquote(cert).split(",")
        return [CaService.fixup_cert_headers_and_footers(cert) for cert in certs]

    @staticmethod
    def get_x509_from_pem(certs: List[str]) -> List[X509]:
        try:
            return [crypto.load_certificate(crypto.FILETYPE_PEM, cert_pem.encode("ascii")) for cert_pem in certs]
        except OpenSSL.crypto.Error as e:
            logger.warning(f"Error occurred while extracting X509 from pem: {e}")
            return []

    @staticmethod
    def fixup_cert_headers_and_footers(cert: str) -> str:
        cert = cert.strip()
        cert = cert.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "")
        body = cert.strip()
        return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"
