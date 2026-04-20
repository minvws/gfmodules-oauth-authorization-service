from collections.abc import Generator
from datetime import datetime, timedelta
from typing import Any, cast

import pytest
from sqlalchemy import JSON, DefaultClause, text

from app.config import ConfigDatabase
from app.db.db import Database
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.db.repository.oauth_refresh_repository import OAuthRefreshRepository
from app.db.session import DbSession


def _configure_refresh_token_table_for_sqlite() -> None:
    extra_claims_column = cast(Any, OAuthRefreshTokenEntity.__table__.c.extra_claims)
    extra_claims_column.type = JSON()
    extra_claims_column.server_default = DefaultClause(text("'{}'"))


def _create_token_entity(
    token_sha256: str,
    expires_at: datetime | None = None,
    revoked: bool = False,
) -> OAuthRefreshTokenEntity:
    return OAuthRefreshTokenEntity(
        token_sha256=token_sha256,
        ura_number="1234567890",
        mtls_x5t_s256="thumbprint",
        audience="test_audience",
        scopes="read write",
        extra_claims={"claim1": "value1"},
        expires_at=expires_at or (datetime.now() + timedelta(hours=1)),
        revoked=revoked,
    )


@pytest.fixture
def database() -> Generator[Database, None, None]:
    _configure_refresh_token_table_for_sqlite()
    db = Database(
        ConfigDatabase(
            dsn="sqlite:///:memory:",
            retry_backoff=[],
            create_tables=True,
        )
    )
    db.generate_tables()
    yield db


@pytest.fixture
def oauth_refresh_repository(database: Database) -> Generator[OAuthRefreshRepository, None, None]:
    with database.get_db_session() as db_session:
        yield OAuthRefreshRepository(db_session)


def _check_if_in_database(session: DbSession, entity: OAuthRefreshTokenEntity) -> bool:
    return session.session.query(OAuthRefreshTokenEntity).filter_by(id=entity.id).first() is not None


def test_get_valid_token_by_sha256(oauth_refresh_repository: OAuthRefreshRepository) -> None:
    token_entity = _create_token_entity("valid_token_hash")
    oauth_refresh_repository.add_one(token_entity)

    retrieved_token = oauth_refresh_repository.get_valid_token_by_sha256("valid_token_hash")

    assert retrieved_token is not None
    assert retrieved_token.token_sha256 == "valid_token_hash"
    assert retrieved_token.ura_number == "1234567890"
    assert retrieved_token.mtls_x5t_s256 == "thumbprint"
    assert retrieved_token.audience == "test_audience"
    assert retrieved_token.scopes == "read write"
    assert retrieved_token.extra_claims == {"claim1": "value1"}
    assert retrieved_token.expires_at > datetime.now()
    assert retrieved_token.revoked is False
    assert _check_if_in_database(oauth_refresh_repository.db_session, retrieved_token) is True


@pytest.mark.parametrize(
    ("expires_at", "revoked", "token_sha256"),
    [
        pytest.param(datetime(2000, 1, 1), False, "expired", id="expired_token"),
        pytest.param(datetime.now() + timedelta(hours=1), True, "revoked", id="revoked_token"),
        pytest.param(datetime.now() + timedelta(hours=1), True, "wrong_id", id="wrong_token_sha256_token"),
    ],
)
def test_get_valid_does_not_return_invalid(
    oauth_refresh_repository: OAuthRefreshRepository,
    expires_at: datetime,
    revoked: bool,
    token_sha256: str,
) -> None:
    token_entity = _create_token_entity(
        token_sha256 if token_sha256 != "wrong_id" else "invalid_token_hash",
        expires_at=expires_at,
        revoked=revoked,
    )
    oauth_refresh_repository.add_one(token_entity)

    retrieved_token = oauth_refresh_repository.get_valid_token_by_sha256(token_sha256)

    assert retrieved_token is None


def test_update_one(oauth_refresh_repository: OAuthRefreshRepository) -> None:
    token_entity = _create_token_entity("update_token_hash")
    oauth_refresh_repository.add_one(token_entity)

    token_entity.scopes = "read write delete"
    updated_token = oauth_refresh_repository.update_one(token_entity)

    assert updated_token is not None
    assert updated_token.scopes == "read write delete"
    assert _check_if_in_database(oauth_refresh_repository.db_session, updated_token) is True


def test_delete_one(oauth_refresh_repository: OAuthRefreshRepository) -> None:
    token_entity = _create_token_entity("delete_token_hash")
    oauth_refresh_repository.add_one(token_entity)

    oauth_refresh_repository.delete_one(token_entity)

    assert _check_if_in_database(oauth_refresh_repository.db_session, token_entity) is False
