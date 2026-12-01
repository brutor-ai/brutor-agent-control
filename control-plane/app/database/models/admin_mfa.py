# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's way back in when the second factor is lost.

* `AdminRecoveryCode`: the recovery codes handed out when 2FA is enabled (and
  again when they are regenerated). Each is stored as a SHA-256 of the
  administrator and the code, never the code; each is good once, and using
  one is a single conditional UPDATE (`used_at IS NULL`), so two requests
  with the same code cannot both pass.
* `AdminMfaReset`: another administrator removing an administrator's second
  factor. A tenant administrator's request needs the approval of a second
  administrator (dual control); a system administrator's completes at once.
  The operator's break-glass command (`python main.py admin-2fa-reset`)
  writes one too, naming the operator and the witness who watched it run.
  Every row stays: it is the record of who reset whose second factor, why,
  and who approved.

`principal` is the principal of the administrator concerned (`tenant`,
`system`): the rows of both live in one table, as their 2FA columns do.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, Index, String, Text, and_, or_, text
from sqlalchemy.sql import func

from app.database import Base

RESET_PENDING = "pending"
RESET_COMPLETED = "completed"
RESET_CANCELLED = "cancelled"
RESET_EXPIRED = "expired"
RESET_STATUSES = (RESET_PENDING, RESET_COMPLETED, RESET_CANCELLED, RESET_EXPIRED)


def effective_status_is(model: Any, status: str, now: datetime) -> Any:
    """The SQL condition of a reset row (`AdminMfaReset` or `EndUserMfaReset`)
    whose effective status at `now` is `status`: a pending request past its
    expiry is expired, as `effective_status` says of one row. A list filters
    in the database with it, so its page and its total agree."""
    lapsed = and_(model.status == RESET_PENDING, model.expires_at <= now)
    if status == RESET_PENDING:
        return and_(model.status == RESET_PENDING, model.expires_at > now)
    if status == RESET_EXPIRED:
        return or_(model.status == RESET_EXPIRED, lapsed)
    return model.status == status

#: How a reset was made.
VIA_CONSOLE = "api"
VIA_BREAK_GLASS = "break_glass"


class AdminRecoveryCode(Base):
    """One recovery code of one administrator."""

    __tablename__ = "admin_recovery_codes"

    id = Column(String(36), primary_key=True)
    principal = Column(String(32), nullable=False, comment="tenant | system: whose administrator")
    admin_id = Column(String(50), nullable=False, comment="The administrator the code is for")
    code_sha256 = Column(
        String(64), nullable=False, comment="SHA-256 (hex) of the administrator and the code; the code is never stored"
    )
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    used_at = Column(DateTime(timezone=True), nullable=True, comment="When it was used; a used code is spent")

    __table_args__ = (
        Index("uix_admin_recovery_codes_code", "principal", "admin_id", "code_sha256", unique=True),
        Index("ix_admin_recovery_codes_admin", "principal", "admin_id"),
        CheckConstraint("code_sha256 ~ '^[0-9a-f]{64}$'", name="ck_admin_recovery_codes_sha256").ddl_if(dialect="postgresql"),
        {"comment": "Administrators' 2FA recovery codes, hashed, each good once"},
    )


class AdminMfaReset(Base):
    """A request to remove an administrator's second factor, and its outcome."""

    __tablename__ = "admin_mfa_resets"

    id = Column(String(36), primary_key=True)
    principal = Column(String(32), nullable=False, comment="tenant | system: the target's principal")
    target_admin_id = Column(String(50), nullable=False)
    target_username = Column(String(100), nullable=False)
    tenant_id = Column(String(255), nullable=True, comment="The target's tenant (null for a system administrator)")
    reason = Column(Text, nullable=False, comment="Why: what the requester was told and checked")
    via = Column(String(32), nullable=False, comment="api | break_glass")
    status = Column(String(16), nullable=False, comment="pending | completed | cancelled | expired")

    requested_by_principal = Column(String(32), nullable=True, comment="Null for the break-glass command")
    requested_by_id = Column(String(50), nullable=True)
    requested_by_name = Column(String(255), nullable=False, comment="The requester (for break glass: the operator)")
    requested_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="A pending request ends unapproved then")

    approved_by_principal = Column(String(32), nullable=True)
    approved_by_id = Column(String(50), nullable=True)
    approved_by_name = Column(
        String(255), nullable=True, comment="The approver (for break glass: the witness named on the command line)"
    )
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_by_name = Column(String(255), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','completed','cancelled','expired')", name="ck_admin_mfa_resets_status"
        ),
        CheckConstraint("via IN ('api','break_glass')", name="ck_admin_mfa_resets_via"),
        CheckConstraint(
            "(status = 'completed') = (completed_at IS NOT NULL)", name="ck_admin_mfa_resets_completed"
        ),
        # One open request per administrator.
        Index(
            "uix_admin_mfa_resets_pending",
            "principal",
            "target_admin_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
            sqlite_where=text("status = 'pending'"),
        ),
        Index("ix_admin_mfa_resets_tenant", "tenant_id", "requested_at"),
        {"comment": "Second-factor resets of administrators: requests, approvals, break-glass records"},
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
            return v.isoformat() if v else None

        return {
            "id": self.id,
            "admin_type": self.principal,
            "target_admin_id": self.target_admin_id,
            "target_username": self.target_username,
            "tenant_id": self.tenant_id,
            "reason": self.reason,
            "via": self.via,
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
