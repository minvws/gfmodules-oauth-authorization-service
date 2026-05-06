import logging
import random
import re
from time import sleep
from typing import Any, Callable, List, ParamSpec, Tuple, Type, TypeVar

from sqlalchemy import Engine, Insert, Result
from sqlalchemy.exc import DatabaseError, DataError, OperationalError, PendingRollbackError
from sqlalchemy.orm import Session
from sqlalchemy.sql.selectable import TypedReturnsRows

from app.db.models.base import Base
from app.db.repository import respository_base
from app.logging.events import DB_CONNECTION_FAILURE, DB_SCHEMA_ERROR, log_event

"""
This module contains the DbSession class, which is a context manager that provides a session to interact with
the database. It also provides methods to add and delete resources from the session, and to commit or rollback the
current transaction.

Usage:

    with DbSession(engine, config) as session:
        repo = session.get_repository(MyModelRepository)
        repo.find_all()
        session.add_resource(MyModel())
        session.commit()
"""


"""
This module contains the DbSession class, which is a context manager that provides a session to interact with
the database. It also provides methods to add and delete resources from the session, and to commit or rollback the
current transaction.

Usage:

    with DbSession(engine, config) as session:
        repo = session.get_repository(MyModel)
        repo.find_all()
        session.add(MyModel())
        session.commit()
"""

logger = logging.getLogger(__name__)

T = TypeVar("T")
P = ParamSpec("P")
R = TypeVar("R", bound=Tuple[Any, ...])


def _extract_dataerror_fields(exc: BaseException, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "table": None,
        "column": None,
        "value_length": None,
        "column_limit": None,
    }

    if not isinstance(exc, DataError):
        return fields

    base_instance: Base | None = None
    for candidate in list(args) + list(kwargs.values()):
        if isinstance(candidate, Base):
            base_instance = candidate
            fields["table"] = candidate.__class__.__tablename__
            break

    diag = getattr(getattr(exc, "orig", None), "diag", None)
    column_name = getattr(diag, "column_name", None)
    message_primary = getattr(diag, "message_primary", None)

    if column_name:
        fields["column"] = column_name

    if message_primary:
        match = re.search(r"\((\d+)\)", message_primary)
        if match:
            fields["column_limit"] = int(match.group(1))

    if base_instance is not None and column_name:
        value = getattr(base_instance, column_name, None)
        if value is not None:
            try:
                fields["value_length"] = len(value)
            except TypeError:
                pass

    return fields


class DbSession:
    _engine: Engine
    _retry_backoff: List[float]

    def __init__(self, engine: Engine, retry_backoff: List[float]) -> None:
        self._engine = engine
        self._retry_backoff = retry_backoff

    def __enter__(self) -> "DbSession":
        """
        Create a new session when entering the context manager
        """
        self.session = Session(self._engine, expire_on_commit=False)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """
        Close the session when exiting the context manager
        """
        self.session.close()

    def get_repository(
        self, repository_class: Type["respository_base.TRepositoryBase"]
    ) -> "respository_base.TRepositoryBase":
        """
        Returns an instantiated repository for the given model class
        """
        if issubclass(repository_class, respository_base.RepositoryBase):
            return repository_class(self)
        raise ValueError(f"No repository registered for model {repository_class}")

    def add(self, entry: Base) -> None:
        """
        Add a resource to the session, so it will be inserted/updated in the database on the next commit

        :param entry:
        :return:
        """
        self._retry(self.session.add, entry)

    def merge(self, entry: Base) -> Base:
        """
        Merge a resource into the session, so it will be inserted/updated in the database on the next commit

        :param entry:
        :return:
        """
        return self._retry(self.session.merge, entry)

    def delete(self, entry: Base) -> None:
        """
        Delete a resource from the session, so it will be deleted from the database on the next commit

        :param entry:
        :return:
        """
        # database cascading will take care of the rest
        self._retry(self.session.delete, entry)

    def commit(self) -> None:
        """
        Commits any pending work in the session to the database

        :return:
        """
        self._retry(self.session.commit)

    def rollback(self) -> None:
        """
        Rollback the current transaction

        :return:
        """
        self._retry(self.session.rollback)

    def expunge(self, entry: Base) -> None:
        """
        Expunge a resource from the session, so it will not be tracked anymore

        :param entry:
        :return:
        """
        self._retry(self.session.expunge, entry)

    def refresh(self, entry: Base) -> None:
        """
        Refresh a resource from the database, so it will be updated with the latest values from the database

        :param entry:
        :return:
        """
        self._retry(self.session.refresh, entry)

    def execute(self, stmt: TypedReturnsRows[R] | Insert) -> Result[R]:
        """
        Execute a statement in the current session

        :param stmt:
        :return:
        """
        return self._retry(self.session.execute, stmt)

    def begin(self) -> Any:
        """
        Begin a new transaction

        :return:
        """
        return self._retry(self.session.begin)

    def _retry(self, f: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
        """
        Retry a function call in case of database errors
        """
        backoff = self._retry_backoff
        attempt = 0
        last_exception: BaseException | None = None

        while True:
            try:
                return f(*args, **kwargs)
            except PendingRollbackError as e:
                last_exception = e
                logger.warning("retrying operation due to %s", type(e).__name__)
                self.session.rollback()
            except OperationalError as e:
                last_exception = e
                log_event(
                    logger,
                    DB_CONNECTION_FAILURE,
                    "retrying operation due to OperationalError",
                    error_type=type(e).__name__,
                    retry_attempt=attempt,
                    backoff_seconds=backoff[0] if backoff else 0,
                )
            except DatabaseError as e:
                log_event(
                    logger,
                    DB_SCHEMA_ERROR,
                    "operation failed due to DatabaseError",
                    error_type=type(e).__name__,
                    retry_attempt=attempt,
                    **_extract_dataerror_fields(e, args, kwargs),
                )
                raise e
            except Exception as e:
                logger.warning("generic Exception during operation: %s", type(e).__name__)
                raise e

            if len(backoff) == 0:
                self._raise_retries_exhausted(last_exception, attempt, args, kwargs)

            logger.debug("retrying operation in %s seconds", backoff[0])
            sleep(backoff[0] + random.uniform(0, 0.1))
            backoff = backoff[1:]
            attempt += 1

    def _raise_retries_exhausted(
        self,
        last_exception: BaseException | None,
        attempt: int,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> None:
        logger.debug("operation failed after all retries")
        fields = (
            _extract_dataerror_fields(last_exception, args, kwargs)
            if last_exception
            else {
                "table": None,
                "column": None,
                "value_length": None,
                "column_limit": None,
            }
        )
        log_event(
            logger,
            DB_SCHEMA_ERROR,
            "operation failed after all retries",
            error_type=type(last_exception).__name__ if last_exception else "UnknownError",
            retry_attempt=attempt,
            **fields,
        )
        raise DatabaseError("Operation failed after all retries", None, BaseException())
