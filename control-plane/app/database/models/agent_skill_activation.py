# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The skill activations the gateway issued (BEH-01): the durable copy.

The gateway decides liveness on its shared store, never from this table
(`services::skill_activation` in the core). A row is written when a load
issues an activation and again when it closes (closed, its run ended, its
lifetime expired, or its parent closed): evidence and the admin view of who
had which skill version active in which run.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String

from app.database import Base

#: How an activation was delivered (the gateway's `skill_activation::origin`).
ACTIVATION_ORIGINS = ("mcp_load", "mcp_skill_entry", "rest", "a2a")
#: Why an activation stopped being usable (`skill_activation::close_reason`).
ACTIVATION_CLOSE_REASONS = ("closed", "run_ended", "expired", "cascade")
#: The deepest nesting the gateway issues (`skill_activation::MAX_DEPTH`).
ACTIVATION_MAX_DEPTH = 8


def _in(column: str, values) -> str:
    return f"{column} IN (" + ",".join(f"'{v}'" for v in values) + ")"


class AgentSkillActivation(Base):
    __tablename__ = "agent_skill_activations"

    #: The activation id: 16 random bytes, base64url (22 characters).
    id = Column(String(32), primary_key=True)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    root_task_id = Column(String(255), nullable=False, comment="The run the activation is bound to")
    principal_ref = Column(String(512), nullable=False, comment="The loader (run_identity::principal_ref)")
    group_id = Column(String(255), nullable=True, comment="The AI System of the load")
    skill_id = Column(
        String(255), ForeignKey("agent_skills.id", ondelete="SET NULL"), nullable=True,
        comment="The skill row the activation binds; NULL once the row is deleted",
    )
    skill_name = Column(String(64), nullable=False)
    skill_version = Column(String(50), nullable=False)
    content_hash = Column(String(64), nullable=True, comment="The bound version's content hash (manifest v2)")
    parent_id = Column(
        String(32), ForeignKey("agent_skill_activations.id", ondelete="SET NULL"), nullable=True,
        comment="The activation this one was loaded under",
    )
    depth = Column(Integer, nullable=False)
    origin = Column(String(24), nullable=False)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    close_reason = Column(String(16), nullable=True)
    revoked_seen_at = Column(
        DateTime(timezone=True), nullable=True,
        comment="When a revocation of its skill was first seen stopping its run",
    )

    __table_args__ = (
        CheckConstraint(_in("origin", ACTIVATION_ORIGINS), name="ck_agent_skill_activations_origin"),
        CheckConstraint(
            "close_reason IS NULL OR " + _in("close_reason", ACTIVATION_CLOSE_REASONS),
            name="ck_agent_skill_activations_close_reason",
        ),
        CheckConstraint(
            f"depth BETWEEN 1 AND {ACTIVATION_MAX_DEPTH}", name="ck_agent_skill_activations_depth",
        ),
        CheckConstraint(
            "(closed_at IS NULL) = (close_reason IS NULL)", name="ck_agent_skill_activations_closed",
        ),
        Index("ix_agent_skill_activations_tenant_run", "tenant_id", "root_task_id"),
        Index("ix_agent_skill_activations_tenant_skill", "tenant_id", "skill_id"),
        Index("ix_agent_skill_activations_tenant_content", "tenant_id", "content_hash", "issued_at"),
    )

    def to_dict(self) -> dict:
        def at(v):
            return v.isoformat() if v else None

        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "root_task_id": self.root_task_id,
            "principal_ref": self.principal_ref,
            "group_id": self.group_id,
            "skill_id": self.skill_id,
            "skill_name": self.skill_name,
            "skill_version": self.skill_version,
            "content_hash": self.content_hash,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "origin": self.origin,
            "issued_at": at(self.issued_at),
            "expires_at": at(self.expires_at),
            "closed_at": at(self.closed_at),
            "close_reason": self.close_reason,
            "revoked_seen_at": at(self.revoked_seen_at),
        }
