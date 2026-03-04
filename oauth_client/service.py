import base64
import hashlib
import hmac
import logging
import ssl
import textwrap
from typing import Any, Dict

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException, Request
from jwt import PyJWKClient

from oauth_client.conf_model import ConfigOAuthClient

SSL_CLIENT_CERT_HEADER_NAME = "x-forwarded-tls-client-cert"

logger = logging.getLogger(__name__)


class ClientOAuthService:
    """
    OAuth2 service for verifying tokens and mTLS binding
    """

    def __init__(self, config: ConfigOAuthClient) -> None:
        self.config = config
        self._ssl_context = self._create_ssl_context()
        self._jwk_client = PyJWKClient(self.config.jwks_url, cache_keys=True, ssl_context=self._ssl_context)

    def _create_ssl_context(self) -> ssl.SSLContext:
        """
        Create an SSL context for mTLS connections to the JWKS endpoint.
        """
        context = ssl.create_default_context()
        if isinstance(self.config.verify_ca, bool) and self.config.verify_ca is True:
            context.verify_mode = ssl.CERT_REQUIRED

        context.load_cert_chain(certfile=self.config.mtls_cert, keyfile=self.config.mtls_key)
        if isinstance(self.config.verify_ca, str):
            context.load_verify_locations(cafile=self.config.verify_ca)

        return context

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

        except Exception as e:
            logger.debug("Failed to decode JWT: %r", str(e))
            raise HTTPException(status_code=401, detail="Invalid token")

        return dict(claims)

    @staticmethod
    def _verify_mtls(request: Request, claims: Dict[str, Any]) -> None:
        """
        Verify mTLS binding by checking cnf.x5t#S256 against presented client certificate thumbprint.
        """

        # Extract presented client certificate thumbprint from request
        cert_data = request.headers.get(SSL_CLIENT_CERT_HEADER_NAME)
        if not cert_data:
            logger.error("Client certificate not presented or verification failed")
            raise HTTPException(status_code=401, detail="Client certificate not presented or verification failed")


        cert_pem = cert_data.split(",")[0]
        cert_pem = ClientOAuthService.enforce_cert_newlines(cert_pem)

        # Calculate thumbprint of presented certificate
        presented_cert = x509.load_pem_x509_certificate(cert_pem.encode())
        cert_der = presented_cert.public_bytes(serialization.Encoding.DER)
        sha256_hash = hashlib.sha256(cert_der).digest()
        request_cert_fp = base64.urlsafe_b64encode(sha256_hash).rstrip(b"=").decode()

        # Compare with cnf.x5t#S256 in token claims
        cnf = claims.get("cnf")
        if cnf is None:
            fp = None
        elif isinstance(cnf, dict):
            fp = cnf.get("x5t#S256")
        else:
            fp = None

        if fp is None:
            logger.debug("mTLS binding failed: cnf.x5t#S256 claim missing")
            raise HTTPException(status_code=401, detail="Invalid token")

        if not hmac.compare_digest(fp, request_cert_fp):
            logger.debug("mTLS binding failed: certificate thumbprint mismatch")
            raise HTTPException(status_code=401, detail="Invalid token")
    
    @staticmethod
    def enforce_cert_newlines(cert_data: str) -> str:
        _CERT_START = "-----BEGIN CERTIFICATE-----"
        _CERT_END = "-----END CERTIFICATE-----"
        
        cert_data = cert_data.split(_CERT_START)[-1].split(_CERT_END)[0].strip()
        result = _CERT_START
        result += "\n"
        result += "\n".join(textwrap.wrap(cert_data.replace(" ", ""), 64))
        result += "\n"
        result += _CERT_END

        return result
