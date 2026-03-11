import contextvars
import logging
import time
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

REQUEST_ID_HEADER = "X-Request-ID"
CLIENT_TRACE_ID_HEADER = "X-Client-Trace-ID"
_DEFAULT_VALUE = "-"

_request_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default=_DEFAULT_VALUE)
_http_method_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("http_method", default=_DEFAULT_VALUE)
_path_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("path", default=_DEFAULT_VALUE)
_client_ip_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("client_ip", default=_DEFAULT_VALUE)
_actor_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("actor", default=_DEFAULT_VALUE)
_client_trace_id_ctx: contextvars.ContextVar[str] = contextvars.ContextVar("client_trace_id", default=_DEFAULT_VALUE)
_access_logger = logging.getLogger("app.access")


def _sanitize_client_trace_id(header_value: str | None) -> str:
    if not header_value:
        return _DEFAULT_VALUE
    try:
        return str(uuid.UUID(header_value))
    except ValueError:
        return _DEFAULT_VALUE


def _get_internal_request_id() -> str:
    return str(uuid.uuid4())


def set_request_context(request: Request, request_id: str) -> None:
    _request_id_ctx.set(request_id)
    _http_method_ctx.set(request.method)
    _path_ctx.set(request.url.path)
    _client_ip_ctx.set(request.client.host if request.client and request.client.host else _DEFAULT_VALUE)


def set_client_trace_id(client_trace_id: str) -> None:
    _client_trace_id_ctx.set(client_trace_id)


def clear_request_context() -> None:
    _request_id_ctx.set(_DEFAULT_VALUE)
    _http_method_ctx.set(_DEFAULT_VALUE)
    _path_ctx.set(_DEFAULT_VALUE)
    _client_ip_ctx.set(_DEFAULT_VALUE)
    _actor_ctx.set(_DEFAULT_VALUE)
    _client_trace_id_ctx.set(_DEFAULT_VALUE)


def set_actor(actor: str) -> None:
    _actor_ctx.set(actor)


def set_request_actor(request: Request, actor: str) -> None:
    """Persist actor on request state and current context for downstream logs."""
    request.state.actor = actor
    set_actor(actor)


class RequestContextLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = _request_id_ctx.get()
        record.http_method = _http_method_ctx.get()
        record.path = _path_ctx.get()
        record.client_ip = _client_ip_ctx.get()
        record.actor = _actor_ctx.get()
        record.client_trace_id = _client_trace_id_ctx.get()
        return True


def add_request_context_filter_to_root() -> None:
    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        has_filter = any(isinstance(existing_filter, RequestContextLogFilter) for existing_filter in handler.filters)
        if not has_filter:
            handler.addFilter(RequestContextLogFilter())


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = _get_internal_request_id()
        trace_header_value = request.headers.get(CLIENT_TRACE_ID_HEADER) or request.headers.get(REQUEST_ID_HEADER)
        client_trace_id = _sanitize_client_trace_id(trace_header_value)

        set_request_context(request, request_id)
        set_client_trace_id(client_trace_id)
        if trace_header_value and client_trace_id == _DEFAULT_VALUE:
            _access_logger.warning("invalid_client_trace_id_header_received")
        start = time.perf_counter()
        try:
            response = await call_next(request)
            actor_from_request = getattr(request.state, "actor", None)
            if actor_from_request:
                set_actor(str(actor_from_request))
            duration_ms = (time.perf_counter() - start) * 1000
            _access_logger.info(
                "request_completed status_code=%s duration_ms=%.2f",
                response.status_code,
                duration_ms,
            )
        finally:
            clear_request_context()

        response.headers[REQUEST_ID_HEADER] = request_id
        if client_trace_id != _DEFAULT_VALUE:
            response.headers[CLIENT_TRACE_ID_HEADER] = client_trace_id
        return response
