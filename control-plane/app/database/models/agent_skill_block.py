# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A tenant's block list for skills: content and repositories no version may
come from (`app/services/agent_skill_block_list.py`).

An entry is lifted, never deleted: who, when and why stay with it. One live
entry per kind and value. What a live entry refuses is held by the database
too (`app/database/skill_block_list_ddl.py`).

Both editions (Community).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import CheckConstraint, Column, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.sql import func

from app.constants.agent_skill_block_list import VALUE_MAX_LENGTH
from app.database import Base, skill_block_list_ddl, skill_original_ddl


def _iso(dt) -> Any:
    return dt.isoformat() if dt else None


class AgentSkillBlock(Base):
    __tablename__ = "agent_skill_blocks"

    id = Column(String(255), primary_key=True, comment="skb-<ULID>")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(16), nullable=False)
    value = Column(String(VALUE_MAX_LENGTH), nullable=False,
                   comment="The content hash, or the key of the repository or owner (repository_identity)")
    bundle_digest = Column(String(71), nullable=True,
                           comment="content_hash: the digest of the version's files (sha256:<hex>), when a version of "
                                   "the tenant had this content hash; NULL: the files are not known")
    original_digest = Column(String(71), nullable=True,
                             comment="content_hash: the digest of the files the version was imported from, when it is known")
    reason = Column(Text, nullable=False, comment="Why: shown with every refusal")
    created_by = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    lifted_by = Column(String(255), nullable=True)
    lifted_at = Column(DateTime(timezone=True), nullable=True, comment="NULL: the entry is live")
    lift_reason = Column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint("kind IN ('content_hash','repository')", name="ck_agent_skill_blocks_kind"),
        CheckConstraint("(lifted_at IS NULL) = (lifted_by IS NULL) AND (lifted_at IS NULL) = (lift_reason IS NULL)",
                        name="ck_agent_skill_blocks_lifted"),
        CheckConstraint("trim(reason) <> '' AND (lift_reason IS NULL OR trim(lift_reason) <> '')",
                        name="ck_agent_skill_blocks_reason"),
        CheckConstraint("CASE kind WHEN 'content_hash' THEN value ~ '^[0-9a-f]{64}$' "
                        "ELSE value = lower(value) AND value ~ '^[^/[:space:]]+(/[^/[:space:]]+)+$' END",
                        name="ck_agent_skill_blocks_value").ddl_if(dialect="postgresql"),
        CheckConstraint("bundle_digest IS NULL OR (kind = 'content_hash' AND bundle_digest ~ '^sha256:[0-9a-f]{64}$')",
                        name="ck_agent_skill_blocks_bundle_digest").ddl_if(dialect="postgresql"),
        CheckConstraint("original_digest IS NULL OR (kind = 'content_hash' AND original_digest ~ '^sha256:[0-9a-f]{64}$')",
                        name="ck_agent_skill_blocks_original_digest").ddl_if(dialect="postgresql"),
        Index("uix_agent_skill_blocks_live", "tenant_id", "kind", "value", unique=True,
              postgresql_where=text("lifted_at IS NULL"), sqlite_where=text("lifted_at IS NULL")),
        Index("ix_agent_skill_blocks_tenant_created", "tenant_id", "created_at"),
    )

    @property
    def live(self) -> bool:
        return self.lifted_at is None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "value": self.value,
            "bundle_digest": self.bundle_digest,
            "original_digest": self.original_digest,
            "reason": self.reason,
            "live": self.live,
            "created_by": self.created_by,
            "created_at": _iso(self.created_at),
            "lifted_by": self.lifted_by,
            "lifted_at": _iso(self.lifted_at),
            "lift_reason": self.lift_reason,
        }

    def mark(self, matched_by: str) -> Dict[str, Any]:
        """What a blocked version or source says of its entry, and how the
        entry matches it (`BlockMatch`)."""
        return {"id": self.id, "kind": self.kind, "value": self.value, "matched_by": matched_by, "reason": self.reason,
                "created_by": self.created_by, "created_at": _iso(self.created_at)}


skill_block_list_ddl.install_on_create(Base.metadata)
skill_original_ddl.install_on_create(Base.metadata)
