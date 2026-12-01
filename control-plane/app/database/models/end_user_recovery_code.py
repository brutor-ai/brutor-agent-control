# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A Portal end user's way through the second step of a sign-in without the
authenticator app.

`EndUserRecoveryCode`: the recovery codes handed out when an end user enables
two-factor authentication (and again when they regenerate them). Each is
stored as a SHA-256 of the tenant, the user and the code, never the code;
each is good once, and using one is a single conditional UPDATE
(`used_at IS NULL`), so two requests with the same code cannot both pass. The
Enterprise gateway's Portal API writes and spends them; the control plane
owns the schema, never writes a code, and deletes a user's codes when an
administrator resets the user's second factor (`end_user_mfa.py`).
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.sql import func

from app.database import Base


class EndUserRecoveryCode(Base):
    """One recovery code of one end user."""

    __tablename__ = "end_user_recovery_codes"

    id = Column(String(36), primary_key=True)
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="The user's tenant"
    )
    end_user_id = Column(
        Integer, ForeignKey("end_users.id", ondelete="CASCADE"), nullable=False, comment="The end user the code is for"
    )
    code_sha256 = Column(
        String(64), nullable=False, comment="SHA-256 (hex) of the tenant, the user and the code; the code is never stored"
    )
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    used_at = Column(DateTime(timezone=True), nullable=True, comment="When it was used; a used code is spent")

    __table_args__ = (
        Index("uix_end_user_recovery_codes_code", "end_user_id", "code_sha256", unique=True),
        Index("ix_end_user_recovery_codes_user", "tenant_id", "end_user_id"),
        CheckConstraint("code_sha256 ~ '^[0-9a-f]{64}$'", name="ck_end_user_recovery_codes_sha256").ddl_if(
            dialect="postgresql"
        ),
        {"comment": "Portal end users' 2FA recovery codes, hashed, each good once"},
    )
