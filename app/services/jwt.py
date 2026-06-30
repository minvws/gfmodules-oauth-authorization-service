import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class JwtService:
    def __init__(
        self,
        x5c_ca_certs: Optional[str] = None,
        allowed_audiences: Optional[list[str]] = None,
    ) -> None:
        # Store path to CA bundle for certificate chain validation
        self.x5c_ca_certs = x5c_ca_certs

        if allowed_audiences is None:
            logger.warning(
                "allowed audiences not configured, any audience will be accepted. This is not recommended for production."
            )
        self.allowed_audiences = allowed_audiences

    def validate_audience(self, audience: str) -> bool:
        """
        Validate that the requested target audience is in the allowed list.
        """
        if self.allowed_audiences is None:
            return True

        return audience in self.allowed_audiences

    @staticmethod
    def make_payload(
        iss: str,
        aud: str,
        sub: str,
        scope: str,
        cnf: str,
        iat: int,
        nbf: int,
        exp: int,
        jti: str,
        extra_claims: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "iss": iss,
            "aud": aud,
            "sub": sub,
            "scope": scope,
            "cnf": {"x5t#S256": cnf},
            "iat": iat,
            "nbf": nbf,
            "exp": exp,
            "jti": jti,
        }

        if extra_claims:
            payload.update(extra_claims)

        return payload
