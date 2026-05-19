import logging
from collections.abc import Generator
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture
from sqlalchemy import String
from sqlalchemy.exc import DatabaseError, DataError, IntegrityError, OperationalError
from sqlalchemy.orm import Mapped, mapped_column

from app.config import ConfigDatabase
from app.db.db import Database
from app.db.models.base import Base
from app.db.session import DbSession, _extract_dataerror_fields
from app.logging.events import Log

_DONT_LEAK_VALUE = "do-not-leak"


class _TestEntity(Base):
    __tablename__ = "_test_session_entity"
    id: Mapped[str] = mapped_column(String(10), primary_key=True, default="x")
    value: Mapped[str] = mapped_column(String(64), nullable=False, default="")


@pytest.fixture
def session() -> Generator[DbSession, None, None]:
    db = Database(ConfigDatabase(dsn="sqlite:///:memory:", retry_backoff=[0.1, 0.2, 0.4], create_tables=True))
    db.generate_tables()
    with db.get_db_session() as s:
        yield s
    db.engine.dispose()


def _data_error(column_name: str | None = None, message_primary: str | None = None) -> DataError:
    orig = RuntimeError(_DONT_LEAK_VALUE)
    orig.diag = SimpleNamespace(column_name=column_name, message_primary=message_primary)  # type: ignore[attr-defined]
    return DataError("stmt", {}, orig)


@pytest.mark.parametrize(
    "exc, entity, expected",
    [
        (OperationalError("stmt", {}, RuntimeError()), None, {}),
        (_data_error(), None, {}),
        (_data_error(), _TestEntity(), {"table": "_test_session_entity"}),
        (
            _data_error(column_name="value", message_primary="character varying(64)"),
            _TestEntity(value="x" * 100),
            {"table": "_test_session_entity", "column": "value", "value_length": 100, "column_limit": 64},
        ),
    ],
)
def test_extract_dataerror_fields(exc: BaseException, entity: _TestEntity | None, expected: dict[str, Any]) -> None:
    base = {"table": None, "column": None, "value_length": None, "column_limit": None}
    args = (entity,) if entity is not None else ()
    assert _extract_dataerror_fields(exc, args, {}) == {**base, **expected}


@pytest.mark.parametrize(
    "exc, event, message",
    [
        (_data_error(), Log.DB_SCHEMA_ERROR, "operation failed due to DatabaseError"),
        (
            IntegrityError("stmt", {}, RuntimeError(_DONT_LEAK_VALUE)),
            Log.DB_SCHEMA_ERROR,
            "operation failed due to DatabaseError",
        ),
        (
            OperationalError("stmt", {}, RuntimeError(_DONT_LEAK_VALUE)),
            Log.DB_CONNECTION_FAILURE,
            "retrying operation due to OperationalError",
        ),
    ],
)
def test_retry_does_not_leak_raw_values(
    caplog: pytest.LogCaptureFixture, session: DbSession, exc: BaseException, event: Any, message: str
) -> None:
    caplog.set_level(logging.DEBUG, logger="app.db.session")
    op = MagicMock(side_effect=[exc, "ok"]) if isinstance(exc, OperationalError) else MagicMock(side_effect=exc)

    if isinstance(exc, OperationalError):
        assert session._retry(op) == "ok"
    else:
        with pytest.raises(type(exc)):
            session._retry(op)

    assert any(getattr(r, "event_id", None) == event.event_id and r.getMessage() == message for r in caplog.records)
    for record in caplog.records:
        serialized_record = " ".join(str(v) for v in vars(record).values())
        assert _DONT_LEAK_VALUE not in serialized_record
        assert record.exc_info is None


def test_retry_raises_after_backoff_exhausted(
    caplog: pytest.LogCaptureFixture, session: DbSession, mocker: MockerFixture
) -> None:
    mocker.patch("app.db.session.sleep")
    op = MagicMock(side_effect=OperationalError("stmt", {}, RuntimeError(_DONT_LEAK_VALUE)))

    caplog.set_level(logging.DEBUG, logger="app.db.session")
    with pytest.raises(DatabaseError):
        session._retry(op)

    assert op.call_count == len(session._retry_backoff) + 1

    exhausted = [
        r
        for r in caplog.records
        if getattr(r, "event_id", None) == Log.DB_SCHEMA_ERROR.event_id
        and r.getMessage() == "operation failed after all retries"
    ]
    assert len(exhausted) == 1
    record = exhausted[0]
    assert getattr(record, "error_type", None) == "OperationalError"
    assert getattr(record, "retry_attempt", None) == len(session._retry_backoff)
    for r in caplog.records:
        serialized_record = " ".join(str(v) for v in vars(r).values())
        assert _DONT_LEAK_VALUE not in serialized_record
