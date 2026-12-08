from dataclasses import dataclass

from app.models.external_id import ExternalId


@dataclass(frozen=True)
class AuthContext:
    """
    Authentication context provided through trusted headers
    """

    certificate_organization_identifier: ExternalId
    client_domains: list[str]
