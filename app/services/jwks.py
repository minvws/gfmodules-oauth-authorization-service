import base64
import logging
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import ConfigJwks

logger = logging.getLogger(__name__)


class JwksService:
    """
    Service for handling JWKS and RSA keys.
    """

    def __init__(self, config: ConfigJwks) -> None:
        self.config = config

    def get_active_kid(self) -> str:
        """
        Get the active Key ID (kid) that we can use for signing JWTs
        """
        return self.config.active_kid

    def get_jwks(self) -> Dict[str, Any]:
        """
        Get the JSON Web Key Set (JWKS) containing public keys.
        """
        out = []
        for kid in self.config.kid_list.split():
            pem_path = self.config.cert_dir + "/" + kid + ".pub"
            pub, cert = _load_rsa_pub_from_pem(pem_path)
            nums = pub.public_numbers()

            item = {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": _b64url_uint(nums.n),
                "e": _b64url_uint(nums.e),
            }
            out.append(item)

        return {"keys": out}

    def get_private_key(self, kid: str) -> rsa.RSAPrivateKey:
        """
        Get the RSA private key for the given Key ID (kid).
        """
        pem_path = self.config.cert_dir + "/" + kid + ".key"
        pem = Path(pem_path).read_bytes()

        priv_key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(priv_key, rsa.RSAPrivateKey):
            raise ValueError(f"{pem_path} does not contain an RSA private key")

        return priv_key


def _load_rsa_pub_from_pem(path: str) -> Tuple[rsa.RSAPublicKey, Optional[x509.Certificate]]:
    """
    Load an RSA public key from a PEM file, which may contain a certificate,
    """
    pem = Path(path).read_bytes()

    # Try certificate first
    cert: Optional[x509.Certificate] = None
    try:
        cert = x509.load_pem_x509_certificate(pem)
        pub = cert.public_key()
    except Exception:
        pub = None

    # Try public key
    if pub is None:
        try:
            pub = serialization.load_pem_public_key(pem)  # type: ignore
        except Exception:
            pub = None

    # Try private key
    if pub is None:
        priv = serialization.load_pem_private_key(pem, password=None)
        pub = priv.public_key()  # type: ignore

    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError(f"{path} does not contain an RSA key/cert")

    return pub, cert


def _b64url_uint(n: int) -> str:
    """
    Base64url encode an unsigned integer per JWK rules (no padding)
    ."""
    if n < 0:
        raise ValueError("n must be non-negative")

    length = max(1, (n.bit_length() + 7) // 8)
    raw = n.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
