import logging

from fastapi import HTTPException
from starlette.requests import Request

from app.models.auth.context import AuthContext
from app.models.auth.headers import AuthHeaders

logger = logging.getLogger(__name__)


def get_auth_ctx(
    request: Request,
) -> AuthContext:
    try:
        auth_headers = AuthHeaders.from_request(request)

        ctx = AuthContext(
            certificate_organization_identifier=auth_headers.certificate_organization_identifier,
            certificate_domain=auth_headers.certificate_domain,
        )
        request.state.auth = ctx
        return ctx

    except ValueError:
        logger.exception("Headers are not correctly enforced in gateway, invalid authorization headers in request.")
        raise HTTPException(status_code=500, detail="Unauthorized request")
