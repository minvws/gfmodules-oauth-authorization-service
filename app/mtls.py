# Request headers that contain the client certificate and its verification status
import base64
import hashlib
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Request

from app.services import ca

SSL_CLIENT_CERT_HEADER_NAME = "x-forwarded-tls-client-cert"


class MtlsException(Exception):
    """Base exception for mTLS errors."""

    pass


def get_mtls_fingerprint_s256(request: Request) -> Optional[str]:
    """
    Extract the mTLS certificate from the request headers and generate its SHA-256 fingerprint.
    """
    certs = ca.CaService.get_pem_from_request(request)
    if not certs:
        raise MtlsException("Missing client certificate")

    return generate_fingerprint(certs[0].encode("ascii"))


def generate_fingerprint(cert_bytes: bytes) -> str:
    """
    Generate the SHA-256 fingerprint (base64url-encoded, no padding) of a PEM-encoded certificate.
    """
    cert = x509.load_pem_x509_certificate(cert_bytes)
    der = cert.public_bytes(serialization.Encoding.DER)
    digest = hashlib.sha256(der).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
