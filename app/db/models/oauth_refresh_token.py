import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import Boolean, DateTime, String, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import Base


class OAuthRefreshTokenEntity(Base):
    __tablename__ = "refresh_tokens"

    # ID of the refresh token
    id: Mapped[uuid.UUID] = mapped_column("id", UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # SHA-256 hash of the refresh token
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    # URA number associated with the refresh token
    ura_number: Mapped[str] = mapped_column(String(10), nullable=False)
    # mTLS certificate thumbprint (SHA-256)
    mtls_x5t_s256: Mapped[str] = mapped_column(String(64), nullable=False)
    # Audience for which the refresh token is valid
    audience: Mapped[str] = mapped_column(String, nullable=False)
    # Scopes associated with the refresh token
    scopes: Mapped[str] = mapped_column(String, nullable=False, default="", server_default=text("''"))
    extra_claims: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    # Expiration time of the refresh token
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Revocation status of the refresh token (True means the token is revoked and cannot be used for further access)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=text("false"))
    # Timestamp when the refresh token was revoked
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    # Timestamp when the refresh token was created
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=datetime.now, server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"<OAuthRefreshTokenEntity(id={self.id}, ura_number={self.ura_number}, revoked={self.revoked})>"
