import logging

import gfmodules.logging as gflog
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.requests import Request

from app.logging.events import Log
from app.models.auth.context import AuthContext
from app.models.auth.headers import AuthHeaders

logger = logging.getLogger(__name__)


def _presented_an_invalid_organization_identifier(error: ValidationError) -> bool:
    return any(
        detail["loc"] == ("certificate_organization_identifier",) and detail["input"] is not None
        for detail in error.errors()
    )


def get_auth_ctx(
    request: Request,
) -> AuthContext:
    try:
        auth_headers = AuthHeaders.from_request(request)

        ctx = AuthContext(
            certificate_organization_identifier=auth_headers.certificate_organization_identifier,
            client_domains=auth_headers.client_domains,
        )
        request.state.auth = ctx
        return ctx

    except ValidationError as e:
        if _presented_an_invalid_organization_identifier(e):
            gflog.emit(
                logger, Log.ORG_IDENTIFIER_VALIDATION_FAILED, "x-gf-act-sub is not a valid organization identifier"
            )
        else:
            logger.exception("Headers are not correctly enforced in gateway, invalid authorization headers in request.")
        raise HTTPException(status_code=500, detail="Unauthorized request")
