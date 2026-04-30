import asyncio
import base64
import logging
import re
import threading
import time
from typing import Any, Dict, Optional

import jwt
from asn1crypto import pem as asn1_pem
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.x509 import Certificate
from fastapi import Request
from pyhanko_certvalidator import CertificateValidator, ValidationContext

from app.logging.events import (
    AUTH_INVALID_REQUEST,
    AUTH_JWT_VERIFICATION_FAILED,
    hash_thumbprint,
    log_event,
)
from app.mtls import MtlsException, get_mtls_fingerprint_s256

logger = logging.getLogger(__name__)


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
    def __init__(
        self,
        expected_audience: str,
        x5c_ca_certs: Optional[str] = None,
        allowed_scopes: Optional[list[str]] = None,
        allowed_audiences: Optional[list[str]] = None,
    ) -> None:
        # Store path to CA bundle for certificate chain validation
        self.x5c_ca_certs = x5c_ca_certs
        self.expected_audience = expected_audience

        if allowed_scopes is None:
            logger.warning(
                "allowed scopes not configured, any scope will be accepted. This is not recommended for production."
            )
        self.allowed_scopes = allowed_scopes

        if allowed_audiences is None:
            logger.warning(
                "allowed audiences not configured, any audience will be accepted. This is not recommended for production."
            )
        self.allowed_audiences = allowed_audiences

    def validate_scope(self, scope: str) -> bool:
        """
        Validate that all requested scopes are allowed.
        """
        if self.allowed_scopes is None:
            return True

        if scope is None or scope.strip() == "":
            return False

        requested_scopes = scope.split(" ")
        for s in requested_scopes:
            s = s.strip()
            if s not in self.allowed_scopes:
                return False

        return True

    def validate_audience(self, audience: str) -> bool:
        """
        Validate that the requested target audience is in the allowed list.
        """
        if self.allowed_audiences is None:
            return True

        return audience in self.allowed_audiences

    def validate(self, jwt_str: str, request: Request) -> dict[str, Any]:
        """
        Validate the JWT token
        """
        cert = self._validate_mtls_and_chain(jwt_str, request)
        claims = self._validate_claims(cert, jwt_str)
        self._validate_replay(claims)
        self._validate_scope(claims["scope"])
        self._validate_target_audience(claims["target_audience"])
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
            log_event(
                logger,
                AUTH_INVALID_REQUEST,
                "mTLS certificate fingerprint missing",
            )
            raise JsonCertificateException("mTLS certificate fingerprint missing (check proxy mTLS config)")

        if not jwt_str or jwt_str.count(".") != 2:
            log_event(
                logger,
                AUTH_INVALID_REQUEST,
                "invalid or missing JWT",
                token_present=bool(jwt_str),
            )
            raise JsonException("Invalid or missing JWT")

        try:
            cert = self._verify_chain_from_x5c(jwt_str, ca_bundle_path=self.x5c_ca_certs)
        except Exception as e:
            logger.debug("certificate validation error: %r", e)
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "untrusted certificate chain in x5c header",
            )
            raise JsonCertificateException("client_assertion x5c certificate chain is untrusted")

        return cert

    def _validate_claims(self, cert: Certificate, jwt_str: str) -> Dict[str, Any]:
        """
        Validate the JWT claims in the client assertion.
        """

        # The token URL is the full URL of this request. The JWT MUST have this as its audience (aud)
        token_url = self.expected_audience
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
            logger.debug("JWT validation error: %r", e)
            log_event(
                logger,
                AUTH_INVALID_REQUEST,
                "JWT invalid",
            )
            raise JsonException(f"JWT invalid: {e}")

        return dict(claims)

    @staticmethod
    def _validate_replay(claims: Any) -> None:
        """
        Validate replay protection using jti claim.
        """
        # Check expiry and jti for replay protection
        jti = claims.get("jti")
        exp = claims.get("exp")

        if not jti or not exp:
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "JWT missing jti or exp claim",
                token_present=True,
            )
            raise JsonReplayException("JWT missing jti or exp claim")

        # Make sure that the JTI has not been seen before (replay protection).
        if not mark_jti_or_reject(jti, exp):
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "JWT replay detected (jti reused)",
                jti_hash=hash_thumbprint(jti),
            )
            raise JsonReplayException("JWT replay detected (jti reused)")

    def _validate_fingerprint(self, claims: Any, request: Request) -> None:
        """
        Check if cnf.x5t#S256 matches mTLS cert fingerprint
        """
        jwt_fp = self._extract_cnf_fingerprint(claims)
        mtls_fp = get_mtls_fingerprint_s256(request)

        if not jwt_fp:
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "JWT missing cnf.x5t#S256",
            )
            raise JsonCertificateException("JWT missing cnf.x5t#S256")

        if jwt_fp != mtls_fp:
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "fingerprint of the mTLS certificate does not match cnf in JWT",
                cert_thumbprint_jwt=hash_thumbprint(jwt_fp),
                cert_thumbprint_presented=hash_thumbprint(mtls_fp),
            )
            raise JsonCertificateException("JWT cnf fingerprint does not match mTLS certificate")

    def _validate_scope(self, scope: str) -> None:
        """
        Validate requested scopes.
        """
        if not self.validate_scope(scope):
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "invalid scope requested",
            )
            raise JsonInvalidScopeException("Invalid scope requested")

    def _validate_target_audience(self, audience: str) -> None:
        """
        Validate the target audience claim. Note that this is NOT the same as the standard JWT audience (aud) claim, but a custom
        claim that we require in the client_assertion to specify the intended audience of the access token that will be requested
        with this client_assertion.
        """
        if self.allowed_audiences is None:
            return

        if audience not in self.allowed_audiences:
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "invalid target audience in JWT claims",
            )
            raise JsonInvalidAudienceException("Invalid target audience in JWT claims")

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
        if not ca_bundle_path:
            raise ValueError("x5c_ca_certs must be configured for JWT validation")

        # This file has one or multiple PEM encoded certs
        with open(ca_bundle_path, "rb") as f:
            ca_pem = f.read()

        # DER bytes for trust_roots
        ca_certs_asn1 = []
        for match in re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", ca_pem, re.DOTALL):
            _, _, der = asn1_pem.unarmor(match)
            ca_certs_asn1.append(asn1_x509.Certificate.load(der))

        header = jwt.get_unverified_header(jwt_str)
        x5c_list = header.get("x5c")
        if not x5c_list or not isinstance(x5c_list, list):
            raise JsonCertificateException("JWT header has no x5c chain")

        # asn1crypto objects for the validator
        x5c_ders = [_b64decode_no_padding(c) for c in x5c_list]
        x5c_asn1 = [asn1_x509.Certificate.load(d) for d in x5c_ders]

        context = ValidationContext(
            trust_roots=ca_certs_asn1,
            allow_fetching=False,
            revocation_mode="soft-fail",
        )

        validator = CertificateValidator(
            end_entity_cert=x5c_asn1[0],
            intermediate_certs=x5c_asn1[1:] if len(x5c_asn1) > 1 else [],
            validation_context=context,
        )

        try:
            asyncio.run(validator.async_validate_path())
        except Exception as e:
            logger.error("certificate validation error: %r", e)
            log_event(
                logger,
                AUTH_JWT_VERIFICATION_FAILED,
                "certificate validation error",
            )
            raise JsonCertificateException(f"Certificate validation failed: {e}")

        # Return the leaf cert as a cryptography object too
        return x509.load_der_x509_certificate(x5c_ders[0])


def _b64decode_no_padding(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.b64decode(data + pad)


# ----------------------------------------------------------------
# We should use redis/keydb instead.
_seen_jti: Dict[str, int] = {}  # jti -> exp
_seen_jti_lock = threading.Lock()


def _cleanup_seen_jti(now: int) -> None:
    for jti, exp in list(_seen_jti.items()):
        if exp <= now:
            _seen_jti.pop(jti, None)


def mark_jti_or_reject(jti: str, exp: int) -> bool:
    now = int(time.time())
    with _seen_jti_lock:
        _cleanup_seen_jti(now)
        if jti in _seen_jti:
            return False

        _seen_jti[jti] = exp
        return True
