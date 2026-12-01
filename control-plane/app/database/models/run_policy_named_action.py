# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The actions a run policy names, and since when.

A step of a named action is written to the database before it acts, so a
rebuilt history always holds every event a policy can read. The Control Plane
keeps this table equal to the action patterns the AI System's policies
reference (enabled or not, either mode), in the same transaction as the
policy write; `named_at` is when a pattern became referenced, and a pattern
dropped and referenced again gets a new time.
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, PrimaryKeyConstraint, String, func

from app.database import Base


class RunPolicyNamedAction(Base):
    __tablename__ = "run_policy_named_actions"

    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, comment="Tenant",
    )
    group_id = Column(
        String(255), ForeignKey("resource_groups.id", ondelete="CASCADE"), nullable=False,
        comment="The AI System whose policies name the pattern",
    )
    pattern = Column(String(512), nullable=False, comment="A canonical action or an applies_to glob")
    named_at = Column(
        DateTime(timezone=True), nullable=False, server_default=func.now(),
        comment="When the pattern became referenced (database clock)",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "group_id", "pattern", name="pk_run_policy_named_actions"),
        CheckConstraint("length(pattern) BETWEEN 1 AND 512", name="ck_run_policy_named_actions_pattern"),
        {"comment": "The actions an AI System's run policies name: their steps are written before they act"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {"pattern": self.pattern, "named_at": self.named_at.isoformat() if self.named_at else None}


__all__ = ["RunPolicyNamedAction"]
