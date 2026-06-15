from abc import ABC, abstractmethod
from typing import Any, Dict

from app.config import ConfigOAuth


class OAuthService(ABC):
    def __init__(self, config: ConfigOAuth) -> None:
        self.config = config

    @abstractmethod
    def generate_token(self, target_aud: str, scopse: str, finger_print: str, *args: Any, **kwargs: Any) -> str:
        pass

    def get_well_known_metadata(self) -> Dict[str, Any]:
        base_url = self.config.base_url or ""

        return {
            "issuer": f"{base_url}",
            "token_endpoint": f"{base_url}/token",
            "jwks_uri": f"{base_url}/jwks.json",
            "grant_types_supported": ["client_credentials"],
            "token_endpoint_auth_methods_supported": [
                "tls_client_auth",
                "private_key_jwt",
            ],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
            "tls_client_certificate_bound_access_tokens": True,
        }
