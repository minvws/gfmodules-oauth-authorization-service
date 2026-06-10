import logging
from typing import Optional

logger = logging.getLogger(__name__)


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
