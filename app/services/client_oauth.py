import base64
import hashlib
import hmac
import logging
from typing import Any, Dict

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException, Request
from jwt import PyJWKClient

from app.config import ConfigClientOAuth

SSL_CLIENT_CERT_HEADER_NAME = "x-proxy-ssl_client_cert"

logger = logging.getLogger(__name__)


class ClientOAuthService:
    """
    Client OAuth2 service for verifying tokens and mTLS binding
    """

    def __init__(self, config: ConfigClientOAuth) -> None:
        self.config = config
        self._jwk_client = PyJWKClient(config.jwks_url, cache_keys=True)

    def verify(self, request: Request) -> Dict[str, Any]:
        """
        Verify an incoming OAuth2 token from the Authorization header.
        """
        auth_header = request.headers.get("authorization")
        if not auth_header or not auth_header.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")

        token = auth_header[7:]  # Remove "Bearer "
        claims = self._verify_token(token)
        self._verify_mtls(request, claims)

        return claims

    def _verify_token(self, token: str) -> Dict[str, Any]:
        """
        Verify JWT token and return claims.
        """
        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                signing_key,
                leeway=30,
                algorithms=["RS256"],
                audience=self.config.audience,
                issuer=self.config.issuer,
                options={
                    "require": ["exp", "iat", "sub", "aud", "iss", "scope", "cnf"],
                },
            )
        except Exception:
            logger.exception("failed to decode JWT")
            raise HTTPException(status_code=401, detail="Invalid token")

        return dict(claims)

    @staticmethod
    def _verify_mtls(request: Request, claims: Dict[str, Any]) -> None:
        """
        Verify mTLS binding by checking cnf.x5t#S256 against presented client certificate thumbprint.
        """

        # Extract presented client certificate thumbprint from request
        cert_pem = request.headers.get(SSL_CLIENT_CERT_HEADER_NAME)
        if not cert_pem:
            raise HTTPException(status_code=401, detail="Client certificate not presented or verification failed")

        # Calculate thumbprint of presented certificate
        try:
            presented_cert = x509.load_pem_x509_certificate(cert_pem.encode())
        except Exception:
            logger.debug("failed to load client certificate from header")
            raise HTTPException(status_code=401, detail="Invalid client certificate")

        cert_der = presented_cert.public_bytes(serialization.Encoding.DER)
        sha256_hash = hashlib.sha256(cert_der).digest()
        request_cert_fp = base64.urlsafe_b64encode(sha256_hash).rstrip(b"=").decode()

        # Compare with cnf.x5t#S256 in token claims
        fp = claims.get("cnf", {}).get("x5t#S256") if isinstance(claims.get("cnf"), dict) else None

        if fp is None:
            logger.debug("mTLS binding failed: cnf.x5t#S256 claim missing")
            raise HTTPException(status_code=401, detail="Invalid token")

        if not hmac.compare_digest(fp, request_cert_fp):
            logger.debug("mTLS binding failed: certificate thumbprint mismatch")
            raise HTTPException(status_code=401, detail="Invalid token")
