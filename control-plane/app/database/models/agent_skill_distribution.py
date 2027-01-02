# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A version's distribution clearance: admission's decision that its files may
be handed to hosts (standard distribution: the MCP Skills extension, the
Portal's local install).

One row per version (skill row), for exactly the content hash decided. The
Control Plane writes it (`app/services/agent_skill_distribution.py`); the
Core Gateway reads it and distributes a version only while its clearance is
admitted, for the version's content hash, under the tenant's policy version
in force, and before `valid_until`. The database forgets a clearance when
what it was decided from changes (`app/database/skill_distribution_ddl.py`).

Both editions (Community).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, text
from sqlalchemy.sql import func

from app.database import Base


def _iso(dt) -> Any:
    return dt.isoformat() if dt else None


class AgentSkillDistributionClearance(Base):
    __tablename__ = "agent_skill_distribution_clearances"

    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), primary_key=True,
                      comment="The version (skill row) decided")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    content_hash = Column(String(64), nullable=False, comment="The content hash the decision is for")
    admitted = Column(Boolean, nullable=False,
                      comment="Admission allows distribution (every requirement but separation of duties)")
    policy_version = Column(Integer, nullable=False, comment="The tenant's admission policy version decided under")
    scanner_versions = Column(JSON, nullable=False, comment="The scanner versions and the content check's version when decided")
    refused = Column(JSON, nullable=False, server_default=text("'[]'"),
                     comment="The unsatisfied requirements: requirement, state, detail")
    decided_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    valid_until = Column(DateTime(timezone=True), nullable=True,
                         comment="When an input ages out (evidence, an exception); NULL: none does")
    decided_by = Column(String(255), nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "admitted": bool(self.admitted),
            "policy_version": self.policy_version,
            "scanner_versions": dict(self.scanner_versions or {}),
            "refused": list(self.refused or []),
            "decided_at": _iso(self.decided_at),
            "valid_until": _iso(self.valid_until),
            "decided_by": self.decided_by,
        }
