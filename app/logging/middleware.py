import logging
import re
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from app.logging.context import client_ip_var, client_trace_id_var, request_id_var

REQUEST_ID_HEADER = "X-Request-ID"
CLIENT_TRACE_ID_HEADER = "X-Client-Trace-ID"

_SAFE_HEADER_VALUE = re.compile(r"[^a-zA-Z0-9\-_]")
_access_logger = logging.getLogger("app.access")


def _sanitize(value: str) -> str:
    return _SAFE_HEADER_VALUE.sub("", value)[:64]


def set_request_actor(request: Request, value: str) -> None:
    """Persist the actor on request.state for downstream access logging."""
    request.state.actor = value


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = str(uuid.uuid4())
        client_ip = request.client.host if request.client else "-"
        client_trace_id = _sanitize(request.headers.get(CLIENT_TRACE_ID_HEADER, "-"))

        token_id = request_id_var.set(request_id)
        token_ip = client_ip_var.set(client_ip)
        token_trace = client_trace_id_var.set(client_trace_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
            response.headers[REQUEST_ID_HEADER] = request_id
            response.headers[CLIENT_TRACE_ID_HEADER] = client_trace_id
            return response
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000)
            _access_logger.info(
                "access",
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": getattr(response, "status_code", None),
                    "duration_ms": duration_ms,
                    "actor": getattr(request.state, "actor", None),
                },
            )
            request_id_var.reset(token_id)
            client_ip_var.reset(token_ip)
            client_trace_id_var.reset(token_trace)
