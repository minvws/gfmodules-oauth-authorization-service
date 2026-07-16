from dataclasses import dataclass

from app.models.oin import Oin


@dataclass(frozen=True)
class AuthContext:
    """
    Authentication context provided through trusted headers
    """

    client_organization_id: Oin
    client_common_name: str
