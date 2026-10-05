from dataclasses import dataclass

from app.models.oin import Oin


@dataclass(frozen=True)
class AuthContext:
    """
    Authentication context provided through trusted headers
    """

    certificate_organization_identifier: Oin
    client_domains: list[str]
