import logging
from typing import Optional

logger = logging.getLogger(__name__)


class JwtService:
    def __init__(
        self,
        expected_audience: str,
        x5c_ca_certs: Optional[str] = None,
        allowed_audiences: Optional[list[str]] = None,
    ) -> None:
        # Store path to CA bundle for certificate chain validation
        self.x5c_ca_certs = x5c_ca_certs
        self.expected_audience = expected_audience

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
