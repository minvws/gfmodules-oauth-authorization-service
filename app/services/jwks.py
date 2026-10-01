import base64
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import ConfigJwks

logger = logging.getLogger(__name__)

MAX_PEM_SIZE = 64 * 1024


class JwksService:
    """
    Service for handling JWKS and RSA keys.
    """

    def __init__(self, config: ConfigJwks) -> None:
        self.config = config
        # Signing keys are loaded from disk once and kept in memory; a key rotation
        # changes active_kid in the config and requires a restart anyway. Concurrent
        # first calls may load the same key twice, which is harmless.
        self._private_keys: Dict[str, rsa.RSAPrivateKey] = {}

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
            if not re.fullmatch(r"[a-zA-Z0-9_\-]+", kid):
                raise ValueError(f"Invalid kid: {kid}")
            pem_path = Path(self.config.cert_dir) / f"{kid}.pub"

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
        Get the RSA private key for the given Key ID (kid), loading it from disk on first use.
        """
        key = self._private_keys.get(kid)
        if key is None:
            key = self._load_private_key(kid)
            self._private_keys[kid] = key
        return key

    def _load_private_key(self, kid: str) -> rsa.RSAPrivateKey:
        if not re.fullmatch(r"[a-zA-Z0-9_\-]+", kid):
            raise ValueError(f"Invalid kid: {kid}")
        pem_path = Path(self.config.cert_dir) / f"{kid}.key"

        with open(pem_path, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if size > MAX_PEM_SIZE:
                raise ValueError(f"PEM file too large: {pem_path}")
            pem = f.read()

        # We should allow our private keys to have passwords
        priv_key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(priv_key, rsa.RSAPrivateKey):
            raise ValueError(f"{pem_path} does not contain an RSA private key")

        return priv_key


def _load_rsa_pub_from_pem(pem_path: Path) -> Tuple[rsa.RSAPublicKey, Optional[x509.Certificate]]:
    """
    Load an RSA public key from a PEM file, which may contain a certificate,
    """
    with open(pem_path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > MAX_PEM_SIZE:
            raise ValueError(f"PEM file too large: {pem_path}")
        pem = f.read()

    # Try certificate first
    cert: Optional[x509.Certificate] = None
    try:
        cert = x509.load_pem_x509_certificate(pem)
        pub = cert.public_key()
    except (ValueError, TypeError):
        pub = None

    # Try public key
    if pub is None:
        try:
            pub = serialization.load_pem_public_key(pem)  # type: ignore
        except (ValueError, TypeError, UnsupportedAlgorithm):
            pub = None

    if not isinstance(pub, rsa.RSAPublicKey):
        raise ValueError(f"{pem_path} does not contain an RSA public key")

    return pub, cert


def _b64url_uint(n: int) -> str:
    """
    Base64url encode an unsigned integer per JWK rules (no padding)
    """
    if n < 0:
        raise ValueError("n must be non-negative")

    length = max(1, (n.bit_length() + 7) // 8)
    raw = n.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
