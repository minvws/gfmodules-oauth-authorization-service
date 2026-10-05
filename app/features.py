from collections.abc import Callable
from dataclasses import dataclass

from pydantic import BaseModel

from app.config import Config


class FeatureInfo(BaseModel):
    id: str
    title: str
    description: str


@dataclass(frozen=True)
class Feature:
    info: FeatureInfo
    enabled: Callable[[Config], bool]


FEATURES: list[Feature] = [
    Feature(
        info=FeatureInfo(
            id="token_issuance",
            title="Token issuance",
            description="Issue OAuth2 access tokens to validated clients",
        ),
        enabled=lambda _: True,
    ),
    Feature(
        info=FeatureInfo(
            id="management_api",
            title="Client validation via beheer API",
            description="Validate clients and their scopes against the beheer API instead of mock scopes",
        ),
        enabled=lambda config: not config.management_api.mock_enabled,
    ),
    Feature(
        info=FeatureInfo(
            id="jwks",
            title="JWKS",
            description="Publish the public keys the access tokens are signed with",
        ),
        enabled=lambda _: True,
    ),
    Feature(
        info=FeatureInfo(
            id="authorization_server_metadata",
            title="Authorization server metadata",
            description="Publish the OAuth2 authorization server metadata",
        ),
        enabled=lambda _: True,
    ),
]


def enabled_features(config: Config) -> list[FeatureInfo]:
    return [feature.info for feature in FEATURES if feature.enabled(config)]
