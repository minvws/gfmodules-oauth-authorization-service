import base64
import logging
import time
from typing import Any, Dict, Optional

import certifi
import jwt
from cryptography import x509
from cryptography.x509 import Certificate
from fastapi import Request
from OpenSSL import crypto

from app.mtls import MtlsException, get_mtls_fingerprint_s256

logger = logging.getLogger(__name__)

ALLOWED_SCOPES = [
    "epd:read",
    "epd:write",
    "prs:read",
]


class JsonException(Exception):
    """
    Base exception for JSON Web Token errors.
    """

    pass


class JsonInvalidAudienceException(JsonException):
    """
    Raised when the JWT audience does not match the expected value.
    """

    pass


class JsonInvalidScopeException(JsonException):
    """
    Raised when the requested scope is invalid.
    """

    pass


class JsonCertificateException(JsonException):
    """
    Raised when there is an issue with the certificate in the JWT.
    """

    pass


class JsonExpiredException(JsonException):
    """
    Raised when a JWT has expired.
    """

    pass


class JsonInvalidSignatureException(JsonException):
    """
    Raised when a JWT has an invalid signature.
    """

    pass


class JsonReplayException(JsonException):
    """
    Raised when a JWT replay is detected.
    """

    pass


class JwtService:
    def __init__(self, x5c_ca_certs: Optional[str] = None):
        # Store path to CA bundle for certificate chain validation
        self.x5c_ca_certs = x5c_ca_certs

    @staticmethod
    def validate_scope(scope: str) -> bool:
        """
        Validate that all requested scopes are allowed.
        """
        if scope is None or scope.strip() == "":
            return False

        requested_scopes = scope.split(" ")
        for s in requested_scopes:
            if s not in ALLOWED_SCOPES:
                return False

        return True

    def validate(self, jwt_str: Optional[str], request: Request) -> Any:
        """
        Validate the JWT token
        """
        cert = self._validate_mtls_and_chain(jwt_str, request)
        claims = self._validate_claims(cert, request, jwt_str or "")
        self._validate_replay(claims)
        self._validate_scope(claims["scope"])
        self._validate_fingerprint(claims, request)

        return claims

    def _validate_mtls_and_chain(self, jwt_str: Optional[str], request: Request) -> Certificate:
        """
        Validate the Mtls connection against the JWT cert and its certificate chain.
        """

        # Fetch mTLS fingerprint from the request
        try:
            mtls_fp = get_mtls_fingerprint_s256(request)
            if not mtls_fp:
                raise MtlsException("mTLS certificate fingerprint missing")
        except MtlsException:
            logger.debug("mTLS certificate fingerprint missing")
            raise JsonCertificateException("mTLS certificate fingerprint missing (check proxy mTLS config)")
        logger.debug("mTLS certificate fingerprint (S256): %s", mtls_fp)

        if not jwt_str or jwt_str.count(".") != 2:
            logger.debug("Invalid or missing JWT")
            raise JsonException("Invalid or missing JWT")

        try:
            cert = self._verify_chain_from_x5c(jwt_str, ca_bundle_path=self.x5c_ca_certs)
        except Exception:
            logger.debug("Untrusted certificate chain in x5c header")
            raise JsonCertificateException("client_assertion x5c certificate chain is untrusted")

        return cert

    @staticmethod
    def _validate_claims(cert: Certificate, request: Request, jwt_str: str) -> Dict[str, Any]:
        """
        Validate the JWT claims in the client assertion.
        """

        # The token URL is the full URL of this request. The JWT MUST have this as its audience (aud)
        token_url = str(request.url)
        if token_url.startswith("http://"):
            token_url = "https://" + token_url[len("http://") :]

        x5c_pub_key = cert.public_key()

        try:
            claims = jwt.decode(
                jwt_str,
                key=x5c_pub_key,  # type: ignore
                algorithms=["RS256"],
                audience=token_url,
                options={
                    "require": ["exp", "iat", "aud", "scope", "target_audience"],
                },
            )
        except jwt.ExpiredSignatureError:
            raise JsonExpiredException("JWT expired")
        except jwt.InvalidAudienceError:
            raise JsonInvalidAudienceException("JWT aud mismatch")
        except jwt.InvalidSignatureError:
            raise JsonInvalidSignatureException("JWT signature invalid")
        except Exception as e:
            raise JsonException(f"JWT invalid: {e}")

        return claims  # type: ignore

    @staticmethod
    def _validate_replay(claims: Any) -> None:
        """
        Validate replay protection using jti claim.
        """
        # Check expiry and jti for replay protection
        jti = claims.get("jti")
        exp = claims.get("exp")

        # Make sure that the JTI has not been seen before (replay protection)
        if not mark_jti_or_reject(jti, exp):
            logger.debug("Reused jti detected in client_assertion: %s", jti)
            raise JsonReplayException("JWT replay detected (jti reused)")

    def _validate_fingerprint(self, claims: Any, request: Request) -> None:
        """
        Check if cnf.x5t#S256 matches mTLS cert fingerprint
        """
        jwt_fp = self._extract_cnf_fingerprint(claims)
        logger.debug("JWT provided fingerprint: %s", jwt_fp)

        mtls_fp = get_mtls_fingerprint_s256(request)
        logger.debug("mTLS fingerprint: %s", mtls_fp)

        if not jwt_fp:
            raise JsonCertificateException("JWT missing cnf.x5t#S256")

        if jwt_fp != mtls_fp:
            logger.debug(
                "Fingerprint of the mTlS certificate does not match cnf in JWT. Wanted: %s, got: %s", jwt_fp, mtls_fp
            )
            raise JsonCertificateException("JWT cnf fingerprint does not match mTLS certificate")

    def _validate_scope(self, scope: str) -> None:
        """
        Validate requested scopes.
        """
        if not self.validate_scope(scope):
            logger.debug("Invalid scope requested: %s", scope)
            raise JsonInvalidScopeException("Invalid scope requested")

    @staticmethod
    def _extract_cnf_fingerprint(claims: Dict[str, Any]) -> Optional[str]:
        """
        Extract the cnf.x5t#S256 fingerprint from the JWT claims.
        """
        cnf = claims.get("cnf")
        if isinstance(cnf, dict):
            fp = cnf.get("x5t#S256")
            if isinstance(fp, str) and fp:
                return fp

        return None

    @staticmethod
    def _verify_chain_from_x5c(jwt_str: str, *, ca_bundle_path: str | None = None) -> x509.Certificate:
        """
        Verify the x5c certificate chain in the JWT header.
        """
        header = jwt.get_unverified_header(jwt_str)
        x5c_list = header.get("x5c")
        if not x5c_list or not isinstance(x5c_list, list):
            raise JsonCertificateException("JWT header has no x5c chain")

        der_list = [_b64decode_no_padding(c) for c in x5c_list]
        openssl_certs = [crypto.load_certificate(crypto.FILETYPE_ASN1, d) for d in der_list]

        leaf = openssl_certs[0]
        intermediates = openssl_certs[1:] if len(openssl_certs) > 1 else None

        store = crypto.X509Store()
        store.load_locations(cafile=ca_bundle_path or certifi.where())

        # Verify leaf (and intermediates if provided) against the trust store
        ctx = crypto.X509StoreContext(store, leaf, intermediates)
        ctx.verify_certificate()  # raises on failure

        # Return the leaf cert as a cryptography object too
        leaf_crypto = x509.load_der_x509_certificate(der_list[0])
        return leaf_crypto


def _b64decode_no_padding(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.b64decode(data + pad)


# ----------------------------------------------------------------
# We should use redis/keydb instead.
_seen_jti: Dict[str, int] = {}  # jti -> exp


def _cleanup_seen_jti(now: int) -> None:
    for jti, exp in list(_seen_jti.items()):
        if exp <= now:
            _seen_jti.pop(jti, None)


def mark_jti_or_reject(jti: str, exp: int) -> bool:
    now = int(time.time())
    _cleanup_seen_jti(now)

    if jti in _seen_jti:
        return False

    _seen_jti[jti] = exp
    return True
