import logging
from typing import Optional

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
