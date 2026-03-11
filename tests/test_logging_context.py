import logging
import uuid

import pytest
from fastapi.testclient import TestClient


def _find_health_record(records: list[logging.LogRecord]) -> logging.LogRecord:
    for record in records:
        if record.name == "app.routers.health" and record.getMessage() == "Checking database health":
            return record
    raise AssertionError("Expected health log record was not emitted")


def test_request_metadata_in_logs(test_client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    request_id = "8d09a486-9f99-41bb-9a77-00ca8bc7906d"

    with caplog.at_level(logging.INFO):
        response = test_client.get("/health", headers={"X-Request-ID": request_id})

    assert response.status_code == 200
    internal_request_id = response.headers["X-Request-ID"]
    assert str(uuid.UUID(internal_request_id)) == internal_request_id
    assert internal_request_id != request_id
    assert response.headers["X-Client-Trace-ID"] == request_id

    record = _find_health_record(caplog.records)
    assert record.request_id == internal_request_id  # type: ignore
    assert record.http_method == "GET"  # type: ignore
    assert record.path == "/health"  # type: ignore
    assert record.client_ip != "-"  # type: ignore
    assert record.actor == "-"  # type: ignore
    assert record.client_trace_id == request_id  # type: ignore

    access_record = next(record for record in caplog.records if record.name == "app.access")
    assert "request_completed status_code=200 duration_ms=" in access_record.getMessage()
    assert access_record.request_id == internal_request_id  # type: ignore
    assert access_record.client_trace_id == request_id  # type: ignore


def test_client_trace_id_header_is_used_and_request_id_overwritten(
    test_client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    client_trace_id = "2d2fee8b-5f57-4956-96fd-a5fa762f0012"
    with caplog.at_level(logging.INFO):
        response = test_client.get(
            "/health",
            headers={
                "X-Request-ID": "example-id",
                "X-Client-Trace-ID": client_trace_id,
            },
        )

    assert response.status_code == 200
    request_id = response.headers["X-Request-ID"]
    assert str(uuid.UUID(request_id)) == request_id
    assert response.headers["X-Client-Trace-ID"] == client_trace_id

    app_records = [r for r in caplog.records if r.name.startswith("app.")]
    assert app_records, "Expected app logs for request lifecycle"
    for record in app_records:
        assert record.request_id == request_id  # type: ignore
        assert record.client_trace_id == client_trace_id  # type: ignore


def test_invalid_client_trace_id_is_dropped(test_client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    raw_client_trace_id = "line1\r\nline2"
    with caplog.at_level(logging.INFO):
        response = test_client.get("/health", headers={"X-Client-Trace-ID": raw_client_trace_id})

    assert response.status_code == 200
    assert "X-Client-Trace-ID" not in response.headers

    warning_record = next(
        record for record in caplog.records if record.getMessage() == "invalid_client_trace_id_header_received"
    )
    assert warning_record.request_id != "-"  # type: ignore

    app_records = [
        r
        for r in caplog.records
        if r.name.startswith("app.") and r.getMessage() != "invalid_client_trace_id_header_received"
    ]
    assert app_records, "Expected app logs for request lifecycle"
    for record in app_records:
        assert record.client_trace_id == "-"  # type: ignore


def test_request_id_generated_when_missing(test_client: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        response = test_client.get("/health")

    assert response.status_code == 200
    request_id = response.headers["X-Request-ID"]

    # Verify the header value is a valid UUID
    assert str(uuid.UUID(request_id)) == request_id
    assert "X-Client-Trace-ID" not in response.headers

    app_records = [r for r in caplog.records if r.name.startswith("app.")]
    assert app_records, "Expected at least one app log record"
    for record in app_records:
        assert record.request_id == request_id  # type: ignore
        assert record.client_trace_id == "-"  # type: ignore
