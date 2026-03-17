import logging
from typing import Dict
from uuid import UUID

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.logging.context import client_ip_var, client_trace_id_var, request_id_var
from app.logging.middleware import (
    CLIENT_TRACE_ID_HEADER,
    REQUEST_ID_HEADER,
    RequestContextMiddleware,
    set_request_actor,
)


@pytest.fixture()
def app() -> FastAPI:
    fastapi = FastAPI()
    fastapi.add_middleware(RequestContextMiddleware)

    @fastapi.get("/example")
    def example() -> Dict[str, bool]:
        return {"ok": True}

    @fastapi.get("/actor")
    def with_actor(request: Request) -> Dict[str, bool]:
        set_request_actor(request, "URA:99999999")
        return {"ok": True}

    return fastapi


@pytest.fixture()
def client(app: FastAPI) -> TestClient:
    return TestClient(app)


def test_request_id_header_in_response(client: TestClient) -> None:
    response = client.get("/example")
    assert REQUEST_ID_HEADER in response.headers
    assert isinstance(UUID(response.headers[REQUEST_ID_HEADER]), UUID)


def test_client_trace_id_echoed_in_response(client: TestClient) -> None:
    response = client.get("/example", headers={CLIENT_TRACE_ID_HEADER: "my-trace"})
    assert response.headers[CLIENT_TRACE_ID_HEADER] == "my-trace"


def test_client_trace_id_sanitized(client: TestClient) -> None:
    response = client.get("/example", headers={CLIENT_TRACE_ID_HEADER: "bad<>chars!!"})
    assert response.headers[CLIENT_TRACE_ID_HEADER] == "badchars"


def test_client_trace_id_truncated_to_64_chars(client: TestClient) -> None:
    long_value = "a" * 100
    response = client.get("/example", headers={CLIENT_TRACE_ID_HEADER: long_value})
    assert len(response.headers[CLIENT_TRACE_ID_HEADER]) == 64


def test_access_log_emitted(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.access"):
        client.get("/example")
    assert any(r.name == "app.access" for r in caplog.records)


def test_access_log_contains_required_fields(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.access"):
        client.get("/example")
    record = next(r for r in caplog.records if r.name == "app.access")
    assert record.method == "GET"  # type: ignore
    assert record.path == "/example"  # type: ignore
    assert record.status_code == 200  # type: ignore
    assert isinstance(record.duration_ms, int)  # type: ignore


def test_access_log_actor_set_via_request_state(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.access"):
        client.get("/actor")
    record = next(r for r in caplog.records if r.name == "app.access")
    assert record.actor == "URA:99999999"  # type: ignore


def test_access_log_actor_none_when_not_set(client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.access"):
        client.get("/example")
    record = next(r for r in caplog.records if r.name == "app.access")
    assert record.actor is None  # type: ignore


def test_context_vars_reset_after_request(client: TestClient) -> None:
    client.get("/example")
    assert request_id_var.get() == "-"
    assert client_ip_var.get() == "-"
    assert client_trace_id_var.get() == "-"
