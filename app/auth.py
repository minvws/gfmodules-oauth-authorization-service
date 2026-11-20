from starlette.requests import Request

from app.models.auth.context import AuthContext
from app.models.auth.headers import AuthHeaders


def get_auth_ctx(
    request: Request,
) -> AuthContext:
    """
    Builds the auth context from the gateway-injected identity headers.

    Raises GatewayHeadersError when they are missing or invalid; the application answers that with a 401.
    """
    auth_headers = AuthHeaders.from_request(request)

    ctx = AuthContext(
        certificate_organization_identifier=auth_headers.certificate_organization_identifier,
        client_domains=auth_headers.client_domains,
    )
    request.state.auth = ctx
    return ctx
