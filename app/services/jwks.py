import re
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from jwcrypto import jwk

from app.config import ConfigJwks

MAX_PEM_SIZE = 64 * 1024
SIGNING_ALGORITHM = "PS256"


class JwksService:
    """
    Service for handling JWKS and RSA keys.
    """

    def __init__(self, config: ConfigJwks) -> None:
        self.config = config
        self._key_cache: dict[Path, jwk.JWK] = {}
        self._key_cache_lock = threading.Lock()

    def get_active_kid(self) -> str:
        """
        Get the active Key ID (kid) that we can use for signing JWTs
        """
        return self.config.active_kid

    def get_jwks(self) -> dict[str, Any]:
        """
        Get the JSON Web Key Set (JWKS) containing public keys.
        """
        out = []
        for kid in self.config.kid_list.split():
            _validate_kid(kid)
            pem_path = Path(self.config.cert_dir) / f"{kid}.pub"
            key = self._get_key(pem_path, kid=kid, require_private=False)
            out.append(key.export_public(as_dict=True))

        return {"keys": out}

    def get_signing_key(self, kid: str) -> jwk.JWK:
        """
        Get the RSA private signing key for the given Key ID (kid).
        """
        _validate_kid(kid)
        pem_path = Path(self.config.cert_dir) / f"{kid}.key"
        return self._get_key(pem_path, kid=kid, require_private=True)

    def _get_key(self, pem_path: Path, *, kid: str, require_private: bool) -> jwk.JWK:
        with self._key_cache_lock:
            cached_key = self._key_cache.get(pem_path)
            if cached_key is not None:
                return cached_key

            key = _load_rsa_jwk(pem_path, kid=kid, require_private=require_private)
            self._key_cache[pem_path] = key
            return key


def _validate_kid(kid: str) -> None:
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", kid):
        raise ValueError(f"Invalid kid: {kid}")


def _load_rsa_jwk(pem_path: Path, *, kid: str, require_private: bool) -> jwk.JWK:
    with open(pem_path, "rb") as pem_file:
        pem = pem_file.read(MAX_PEM_SIZE + 1)
    if len(pem) > MAX_PEM_SIZE:
        raise ValueError(f"PEM file too large: {pem_path}")

    invalid_key_message = f"{pem_path} does not contain a valid RSA key"

    try:
        key = jwk.JWK.from_pem(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm, jwk.InvalidJWKValue) as error:
        raise ValueError(invalid_key_message) from error

    if key["kty"] != "RSA" or key.has_private is not require_private:
        raise ValueError(invalid_key_message)

    key.update(kid=kid, use="sig", alg=SIGNING_ALGORITHM)
    return key
