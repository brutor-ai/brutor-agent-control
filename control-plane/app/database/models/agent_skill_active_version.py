# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The tenant's active version of a skill name.

An operator may select which published version of a name the tenant's
groups reach by that name (`skill_orchestrator::resolve_skill_for_group` in
the Core Gateway): a rollback is the selection of an older published
version. Without a selection a group reaches the highest published version
assigned to it. A group's pin (`resource_group_agent_skills.version_pinned`)
comes before the selection. One row per tenant and name; the database keeps
the selection on a published version of that name
(`app/database/skill_lifecycle_ddl.py`).
"""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, ForeignKey, String, Text

from app.database import Base


class AgentSkillActiveVersion(Base):
    __tablename__ = "agent_skill_active_versions"
    __table_args__ = {
        "comment": "The version of a skill name the tenant's groups reach by name when no pin applies",
    }

    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True,
        comment="The tenant",
    )
    skill_name = Column(String(255), primary_key=True, comment="The skill's name")
    agent_skill_id = Column(
        String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False, index=True,
        comment="The selected version (a published row of that name)",
    )
    selected_by = Column(String(255), nullable=False, comment="Who selected it")
    selected_at = Column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc),
        comment="When it was selected",
    )
    reason = Column(Text, nullable=True, comment="Why (for example: rollback from 1.2.0)")

    def to_dict(self) -> dict:
        return {
            "skill_name": self.skill_name,
            "skill_id": self.agent_skill_id,
            "selected_by": self.selected_by,
            "selected_at": self.selected_at.isoformat() if self.selected_at else None,
            "reason": self.reason,
        }
