from typing import Optional


class JwtService:
    def __init__(
        self,
        allowed_audiences: list[str],
        x5c_ca_certs: Optional[str] = None,
    ) -> None:
        if not allowed_audiences:
            raise ValueError("allowed_audiences must contain at least one audience")
        self.allowed_audiences = allowed_audiences

        # Store path to CA bundle for certificate chain validation
        self.x5c_ca_certs = x5c_ca_certs

    def validate_audience(self, audience: str) -> bool:
        """
        Validate that the requested target audience is in the allowed list.
        """
        return audience in self.allowed_audiences
