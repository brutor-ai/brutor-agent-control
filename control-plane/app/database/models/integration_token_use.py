# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Partner tokens already used.

The `jti` of every partner OIDC token the findings route accepted, so a token
is used once. A row is deleted by the identity detector's scheduler once its
token has expired (plus five minutes of clock skew).
"""

from __future__ import annotations

from sqlalchemy import Column, DateTime, ForeignKey, Index, PrimaryKeyConstraint, String

from app.database import Base


class IntegrationTokenUse(Base):
    __tablename__ = "integration_token_uses"

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    credential_id = Column(
        String(64),
        ForeignKey("integration_credentials.id", ondelete="CASCADE"),
        nullable=False,
        comment="The integration credential the token was accepted for",
    )
    jti = Column(String(255), nullable=False, comment="The token's jti")
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="The token's exp")

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "credential_id", "jti", name="pk_integration_token_uses"),
        Index("ix_integration_token_uses_expiry", "expires_at"),
        {"comment": "The jti of every accepted partner OIDC token, so a token is used once"},
    )


__all__ = ["IntegrationTokenUse"]
