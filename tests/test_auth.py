from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging.middleware import RequestContextMiddleware
from gfmodules.logging.testing import capture_records

from app.auth import get_auth_ctx
from app.logging.events import CERTIFICATE_ORGANIZATION_IDENTIFIER, Log

CLIENT = {"x-gf-act-cn": "client.example"}
VALID_ORGANIZATION_IDENTIFIER = "00000001123456780000"


def _validation_failures(headers: dict[str, str]) -> tuple[int, list[str | None]]:
    fastapi = FastAPI()
    fastapi.add_middleware(RequestContextMiddleware)

    @fastapi.get("/protected", dependencies=[Depends(get_auth_ctx)])
    def protected() -> None:
        return None

    with capture_records("app.auth") as captured:
        response = TestClient(fastapi).get("/protected", headers=headers)

    failures = [
        entry.message.get(CERTIFICATE_ORGANIZATION_IDENTIFIER.name)
        for entry in captured.for_event(Log.ORG_IDENTIFIER_VALIDATION_FAILED)
    ]
    return response.status_code, failures


def test_only_an_invalid_organization_identifier_is_logged_as_a_validation_failure() -> None:
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "not-an-identifier"}) == (500, ["not-an-identifier"])
    assert _validation_failures(CLIENT) == (500, [])
    assert _validation_failures({**CLIENT, "x-gf-act-sub": VALID_ORGANIZATION_IDENTIFIER}) == (200, [])


def test_a_rejected_organization_identifier_is_logged_cleaned_and_truncated() -> None:
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "not an <identifier>"}) == (500, ["notanidentifier"])
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "9" * 100}) == (500, ["9" * 64])
