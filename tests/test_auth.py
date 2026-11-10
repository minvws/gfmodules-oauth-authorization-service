from typing import Any

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from gfmodules.logging.testing import capture_records

from app.auth import get_auth_ctx
from app.logging.events import Log

VALID_OIN = "00000001123456780000"


def _oin_failures(headers: dict[str, str]) -> tuple[int, list[Any]]:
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


def test_only_an_invalid_oin_is_logged_as_an_oin_validation_failure() -> None:
    assert _oin_failures({"x-gf-act-sub": "not-an-oin", "x-gf-act-cn": "client.example"}) == (500, ["not-an-oin"])
    assert _oin_failures({"x-gf-act-cn": "client.example"}) == (500, [])
    assert _oin_failures({"x-gf-act-sub": VALID_OIN, "x-gf-act-cn": "client.example"}) == (200, [])
