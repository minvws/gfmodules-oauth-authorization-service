from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging.middleware import RequestContextMiddleware
from gfmodules.logging.testing import CapturedRecords, capture_records

from app.auth import get_auth_ctx
from app.logging.events import CERTIFICATE_ORGANIZATION_IDENTIFIER, Log

CLIENT = {"x-gf-act-cn": "client.example"}
VALID_ORGANIZATION_IDENTIFIER = "00000001123456780000"


def _protected_request(headers: dict[str, str]) -> tuple[int, CapturedRecords]:
    fastapi = FastAPI()
    fastapi.add_middleware(RequestContextMiddleware)

    @fastapi.get("/protected", dependencies=[Depends(get_auth_ctx)])
    def protected() -> None:
        return None

    with capture_records("app.auth") as captured:
        response = TestClient(fastapi).get("/protected", headers=headers)
    return response.status_code, captured


def _validation_failures(headers: dict[str, str]) -> tuple[int, list[str | None]]:
    status_code, captured = _protected_request(headers)
    failures = [
        entry.message.get(CERTIFICATE_ORGANIZATION_IDENTIFIER.name)
        for entry in captured.for_event(Log.ORG_IDENTIFIER_VALIDATION_FAILED)
    ]
    return status_code, failures


def _invalid_requests(headers: dict[str, str]) -> tuple[int, list[str]]:
    status_code, captured = _protected_request(headers)
    return status_code, [entry.message["error_reason"] for entry in captured.for_event(Log.AUTH_INVALID_REQUEST)]


def test_only_an_invalid_organization_identifier_is_logged_as_a_validation_failure() -> None:
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "not-an-identifier"}) == (500, ["not-an-identifier"])
    assert _validation_failures(CLIENT) == (500, [])
    assert _validation_failures({**CLIENT, "x-gf-act-sub": VALID_ORGANIZATION_IDENTIFIER}) == (200, [])


def test_a_rejected_organization_identifier_is_logged_cleaned_and_truncated() -> None:
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "not an <identifier>"}) == (500, ["notanidentifier"])
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "9" * 100}) == (500, ["9" * 64])


def test_missing_gateway_headers_are_reported_as_an_invalid_request() -> None:
    assert _invalid_requests(CLIENT) == (500, ["gateway headers missing: x-gf-act-sub"])
    assert _invalid_requests({}) == (500, ["gateway headers missing: x-gf-act-sub, x-gf-act-cn"])
    assert _invalid_requests({**CLIENT, "x-gf-act-sub": "not-an-identifier"}) == (500, [])
    assert _invalid_requests({**CLIENT, "x-gf-act-sub": VALID_ORGANIZATION_IDENTIFIER}) == (200, [])
