# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Dynamic client registration (RFC 7591): who may register a client.

Each identity provider says whether clients may register themselves against
it (`IdPServer.dcr_mode`):

    disabled               nobody (the default)
    initial_access_token   only a caller presenting an initial access token
                           an administrator issued (RFC 7591 §3.1)
    open                   anyone, under the endpoint's rate limits and the
                           tenant's quota (what MCP clients expect of a
                           public server)

`DcrInitialAccessToken` is such a token: issued by an administrator for one
identity provider, stored as its SHA-256 only, expiring, good for a number of
registrations, and revocable. A registration spends one use with ONE
conditional UPDATE (`uses < max_uses`), so the last use cannot be spent twice.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.sql import func

from app.database import Base

DCR_DISABLED = "disabled"
DCR_INITIAL_ACCESS_TOKEN = "initial_access_token"
DCR_OPEN = "open"
DCR_MODES = (DCR_DISABLED, DCR_INITIAL_ACCESS_TOKEN, DCR_OPEN)


class DcrInitialAccessToken(Base):
    """An initial access token for dynamic client registration."""

    __tablename__ = "dcr_initial_access_tokens"

    id = Column(String(36), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    idp_id = Column(String(255), ForeignKey("idp_servers.id", ondelete="CASCADE"), nullable=False)
    label = Column(String(255), nullable=False, comment="What the token is for, as the administrator wrote it")
    token_sha256 = Column(String(64), nullable=False, comment="SHA-256 (hex) of the token; the token is never stored")
    max_uses = Column(Integer, nullable=False, comment="How many clients the token may register")
    uses = Column(Integer, nullable=False, default=0, server_default="0", comment="How many it has registered")
    created_by = Column(String(255), nullable=False, comment="The administrator who issued it")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("uix_dcr_initial_access_tokens_sha256", "token_sha256", unique=True),
        Index("ix_dcr_initial_access_tokens_idp", "tenant_id", "idp_id"),
        CheckConstraint("max_uses >= 1 AND uses >= 0 AND uses <= max_uses", name="ck_dcr_initial_access_tokens_uses"),
        CheckConstraint("expires_at > created_at", name="ck_dcr_initial_access_tokens_expiry"),
        {"comment": "Initial access tokens for dynamic client registration (RFC 7591 §3.1), hashed"},
    )

    def state(self, now: datetime | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        expires = self.expires_at if self.expires_at.tzinfo else self.expires_at.replace(tzinfo=timezone.utc)
        if self.revoked_at is not None:
            return "revoked"
        if expires <= now:
            return "expired"
        if self.uses >= self.max_uses:
            return "used_up"
        return "active"

    def to_dict(self) -> Dict[str, Any]:
        def iso(v):
            return v.isoformat() if v else None

        return {
            "id": self.id,
            "idp_id": self.idp_id,
            "label": self.label,
            "max_uses": self.max_uses,
            "uses": self.uses,
            "created_by": self.created_by,
            "created_at": iso(self.created_at),
            "expires_at": iso(self.expires_at),
            "revoked_at": iso(self.revoked_at),
            "last_used_at": iso(self.last_used_at),
            "state": self.state(),
        }
