from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.sql.functions import func

from app.db.decorator import repository
from app.db.models.oauth_refresh_token import OAuthRefreshTokenEntity
from app.db.repository.respository_base import RepositoryBase


@repository(OAuthRefreshTokenEntity)
class OAuthRefreshRepository(RepositoryBase):
    def get_valid_token_by_sha256(self, token_hash: str) -> OAuthRefreshTokenEntity | None:
        """
        Retrieve a valid (not expired, not revoked) OAuth refresh token by its SHA-256 hash.
        """
        stmt = select(OAuthRefreshTokenEntity).where(
            OAuthRefreshTokenEntity.token_sha256 == token_hash,
            OAuthRefreshTokenEntity.expires_at > func.now(),
            OAuthRefreshTokenEntity.revoked == False,  # noqa: E712
        )
        result = self.db_session.execute(stmt).scalars().first()
        return result

    def update_one(self, entity: OAuthRefreshTokenEntity) -> OAuthRefreshTokenEntity:
        """
        Update an existing OAuth refresh token entity in the database.
        """
        try:
            self.db_session.merge(entity)
            self.db_session.commit()
            return entity
        except SQLAlchemyError as exc:
            self.db_session.rollback()
            raise exc

    def add_one(self, entity: OAuthRefreshTokenEntity) -> OAuthRefreshTokenEntity:
        """
        Add a new OAuth refresh token entity to the database.
        """
        try:
            self.db_session.add(entity)
            self.db_session.commit()
            return entity
        except SQLAlchemyError as exc:
            self.db_session.rollback()
            raise exc

    def delete_one(self, entity: OAuthRefreshTokenEntity) -> None:
        """
        Delete an existing OAuth refresh token entity from the database.
        """
        try:
            self.db_session.delete(entity)
            self.db_session.commit()
        except SQLAlchemyError as exc:
            self.db_session.rollback()
            raise exc
