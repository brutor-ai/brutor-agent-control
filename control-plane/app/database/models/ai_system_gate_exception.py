# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Gate exceptions: a time-boxed exception to an AI System's workload-identity
requirement.

While an exception is active (not revoked and `expires_at` in the future),
the production floor of its AI System accepts network-bound keys
(`bound_key`) instead of workload identity. Revoking an exception keeps the
row: an exception is evidence of what the gate accepted and why. At most one
active exception per system and requirement is enforced by the control plane
under a row lock on the system, not by an index (an index cannot read
`now()`).
"""

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.sql import func

from app.database import Base

REQUIREMENT_WORKLOAD_IDENTITY = "workload_identity_enforced"
GRANTED_LEVEL_BOUND_KEY = "bound_key"
#: The longest an exception may run, in days.
MAX_EXCEPTION_DAYS = 180


class AISystemGateException(Base):
    """One exception to an AI System's workload-identity gate requirement."""

    __tablename__ = "ai_system_gate_exceptions"

    id = Column(String(64), primary_key=True, comment="Exception id")
    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this record belongs to",
    )
    ai_system_id = Column(
        String(255),
        ForeignKey("resource_groups.id", ondelete="CASCADE"),
        nullable=False,
        comment="The AI System the exception is for",
    )
    requirement = Column(String(64), nullable=False, comment="The gate requirement it lowers")
    granted_level = Column(String(16), nullable=False, comment="The level it accepts instead")
    justification = Column(Text, nullable=False, comment="Why the exception was granted")
    granted_by = Column(String(255), nullable=False, comment="The administrator's user name")
    granted_by_id = Column(String(255), nullable=True, comment="The administrator's id")
    granted_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        comment="When the exception was granted",
    )
    expires_at = Column(DateTime(timezone=True), nullable=False, comment="When it lapses")
    revoked_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When it was revoked; the row stays as evidence",
    )
    revoked_by = Column(String(255), nullable=True, comment="Who revoked it")
    reminded_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When the expiry reminder was raised",
    )

    __table_args__ = (
        CheckConstraint(
            "requirement = 'workload_identity_enforced'",
            name="ck_gate_exceptions_requirement",
        ),
        CheckConstraint("granted_level = 'bound_key'", name="ck_gate_exceptions_level"),
        CheckConstraint(
            "char_length(justification) BETWEEN 20 AND 4000",
            name="ck_gate_exceptions_justification",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "expires_at > granted_at AND expires_at <= granted_at + interval '180 days'",
            name="ck_gate_exceptions_window",
        ).ddl_if(dialect="postgresql"),
        Index("ix_gate_exceptions_system", "tenant_id", "ai_system_id", "expires_at"),
        {"comment": "Time-boxed exceptions to an AI System's workload-identity gate requirement"},
    )


__all__ = [
    "AISystemGateException",
    "GRANTED_LEVEL_BOUND_KEY",
    "MAX_EXCEPTION_DAYS",
    "REQUIREMENT_WORKLOAD_IDENTITY",
]
