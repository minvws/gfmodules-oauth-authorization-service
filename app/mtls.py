# Request headers that contain the client certificate and its verification status
import base64
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def generate_fingerprint(cert_bytes: bytes) -> str:
    """
    Generate the SHA-256 fingerprint (base64url-encoded, no padding) of a PEM-encoded certificate.
    """
    cert = x509.load_pem_x509_certificate(cert_bytes)
    der = cert.public_bytes(serialization.Encoding.DER)
    digest = hashlib.sha256(der).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
