from typing import Any

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging.testing import capture_records

from app.auth import get_auth_ctx
from app.logging.events import Log

CLIENT = {"x-gf-act-cn": "client.example"}
VALID_ORGANIZATION_IDENTIFIER = "00000001123456780000"


def _validation_failures(headers: dict[str, str]) -> tuple[int, list[Any]]:
    fastapi = FastAPI()

    @fastapi.get("/protected", dependencies=[Depends(get_auth_ctx)])
    def protected() -> None:
        return None

    with capture_records("app.auth") as captured:
        response = TestClient(fastapi).get("/protected", headers=headers)

    failures = [
        entry.record.presented_organization_identifier  # type: ignore[attr-defined]
        for entry in captured.entries
        if getattr(entry.record, "event_id", None) == Log.ORG_IDENTIFIER_VALIDATION_FAILED.event_id
    ]
    return response.status_code, failures


def test_only_an_invalid_organization_identifier_is_logged_as_a_validation_failure() -> None:
    assert _validation_failures({**CLIENT, "x-gf-act-sub": "not-an-identifier"}) == (500, ["not-an-identifier"])
    assert _validation_failures(CLIENT) == (500, [])
    assert _validation_failures({**CLIENT, "x-gf-act-sub": VALID_ORGANIZATION_IDENTIFIER}) == (200, [])
