# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator removing a Portal end user's second factor.

`EndUserMfaReset` is the administrators' `AdminMfaReset`
(`app/database/models/admin_mfa.py`) for the Portal's end users: a tenant
administrator's request needs the approval of a second administrator (dual
control); a system administrator's completes at once. A completed reset
removes the user's TOTP secret, its verified-at and every recovery code, and
ends every Portal session of the user. Every row stays: it is the record of
who reset whose second factor, why, and who approved. The row outlives its
user (`end_user_id` is set to null; the user name is kept) and goes with its
tenant.

The routes are the Enterprise Edition's (the Portal):
`brutor_enterprise/portal/endpoints/end_user_security.py`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.sql import func

from app.database import Base
from app.database.models.admin_mfa import RESET_EXPIRED, RESET_PENDING


class EndUserMfaReset(Base):
    """A request to remove an end user's second factor, and its outcome."""

    __tablename__ = "end_user_mfa_resets"

    id = Column(String(36), primary_key=True)
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="The end user's tenant"
    )
    end_user_id = Column(
        Integer,
        ForeignKey("end_users.id", ondelete="SET NULL"),
        nullable=True,
        comment="The end user (null once the user is deleted; the record stays)",
    )
    target_username = Column(String(255), nullable=False, comment="The end user's name when the reset was requested")
    reason = Column(Text, nullable=False, comment="Why: what the requester was told and checked")
    status = Column(String(16), nullable=False, comment="pending | completed | cancelled | expired")

    requested_by_principal = Column(String(32), nullable=False, comment="tenant | system: the requester's principal")
    requested_by_id = Column(String(50), nullable=False)
    requested_by_name = Column(String(255), nullable=False)
    requested_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="A pending request ends unapproved then")

    approved_by_principal = Column(String(32), nullable=True)
    approved_by_id = Column(String(50), nullable=True)
    approved_by_name = Column(String(255), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_by_name = Column(String(255), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','completed','cancelled','expired')", name="ck_end_user_mfa_resets_status"
        ),
        CheckConstraint(
            "(status = 'completed') = (completed_at IS NOT NULL)", name="ck_end_user_mfa_resets_completed"
        ),
        CheckConstraint(
            "(status = 'cancelled') = (cancelled_at IS NOT NULL)", name="ck_end_user_mfa_resets_cancelled"
        ),
        CheckConstraint("length(btrim(reason)) >= 10", name="ck_end_user_mfa_resets_reason").ddl_if(
            dialect="postgresql"
        ),
        # One open request per end user.
        Index(
            "uix_end_user_mfa_resets_pending",
            "end_user_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        Index("ix_end_user_mfa_resets_tenant", "tenant_id", "requested_at"),
        {"comment": "Second-factor resets of Portal end users: requests, approvals, outcomes"},
    )

    def effective_status(self, now: datetime | None = None) -> str:
        if self.status != RESET_PENDING:
            return self.status
        expires = self.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return RESET_EXPIRED if expires is not None and expires <= (now or datetime.now(timezone.utc)) else RESET_PENDING

    def to_dict(self) -> Dict[str, Any]:
        def iso(v):
            if v is None:
                return None
            return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat()

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "end_user_id": self.end_user_id,
            "target_username": self.target_username,
            "reason": self.reason,
            "status": self.effective_status(),
            "requested_by": self.requested_by_name,
            "requested_by_id": self.requested_by_id,
            "requested_at": iso(self.requested_at),
            "expires_at": iso(self.expires_at),
            "approved_by": self.approved_by_name,
            "completed_at": iso(self.completed_at),
            "cancelled_by": self.cancelled_by_name,
            "cancelled_at": iso(self.cancelled_at),
        }
