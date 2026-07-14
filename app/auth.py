import logging

from fastapi import HTTPException
from starlette.requests import Request

from app.models.auth.context import AuthContext
from app.models.auth.headers import AuthHeaders
from app.models.oin import Oin

logger = logging.getLogger(__name__)


def get_auth_ctx(
    request: Request,
) -> AuthContext:
    try:
        auth_headers = AuthHeaders.from_request(request)
    except ValueError as e:
        logger.exception("Headers are not correctly enforced in gateway, invalid authorization headers in request.", e)
        raise HTTPException(status_code=403, detail="Unauthorized request")

    ctx = AuthContext(
        client_organization_id=Oin(auth_headers.client_organization_id),
        client_common_name=auth_headers.client_common_name)
    request.state.auth = ctx
    return ctx
