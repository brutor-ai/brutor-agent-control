# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill dependency inventory: what a version's files declare and lock
(SEC-03, the inventory part).

* `agent_skill_dependency_inventories`: one inventory of one version's exact
  content hash, in one inventory format: the manifests found (path, kind,
  status, error code, flags), the counts, whether it is complete, and the
  publisher trust status (`unsigned`, `unknown`; `verified` and `invalid` are
  reserved for signature verification). Fixed once written.
* `agent_skill_inventory_dependencies`: each dependency of an inventory:
  ecosystem, name, version spec, source kind, pinned, hashed, the lockfile
  that resolves it, the effective pinning and hashing, scope, file and line.
  Fixed once written. Indexed by tenant, ecosystem and name, so the skills
  that use a package can be found.

Nothing of a URL is kept (only its kind), and nothing is executed to build
it (`app/services/agent_skill_admission/inventory.py`). The database refuses
an UPDATE of either table and holds the content hash to 64 lower-case hex
characters (`app/database/skill_inventory_ddl.py`, Postgres). Both editions
(Community).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base, skill_inventory_ddl


class AgentSkillDependencyInventory(Base):
    __tablename__ = "agent_skill_dependency_inventories"
    __table_args__ = (
        UniqueConstraint("skill_id", "content_hash", "format_version", name="uq_skill_dependency_inventory"),
        CheckConstraint("publisher_trust IN ('verified','unsigned','unknown','invalid')",
                        name="ck_skill_dependency_inventory_trust"),
        CheckConstraint("dependency_count >= 0 AND unpinned_count >= 0 AND unhashed_count >= 0 "
                        "AND unpinned_count <= dependency_count AND unhashed_count <= dependency_count",
                        name="ck_skill_dependency_inventory_counts"),
        Index("ix_skill_dependency_inventory_lookup", "tenant_id", "skill_id", "content_hash"),
    )

    id = Column(String(255), primary_key=True, comment="skdi-<ULID>")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    skill_id = Column(String(255), ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
                      comment="The version (skill row) inventoried")
    content_hash = Column(String(64), nullable=False,
                          comment="The content hash of the exact files inventoried")
    format_version = Column(Integer, nullable=False, comment="The inventory format (inventory.FORMAT_VERSION)")
    publisher_trust = Column(String(16), nullable=False,
                             comment="unsigned or unknown (verified and invalid: signature verification, later)")
    signature_files = Column(JSON, nullable=False, default=list,
                             comment="Paths of signature or attestation material found (not verified)")
    complete = Column(Boolean, nullable=False,
                      comment="Every manifest parsed and nothing cut: false with an unsupported, refused or "
                              "partial manifest")
    truncated = Column(Boolean, nullable=False)
    manifests = Column(JSON, nullable=False, default=list,
                       comment="Each manifest: path, kind, status, error code, dependency_count, flags")
    dependency_count = Column(Integer, nullable=False)
    unpinned_count = Column(Integer, nullable=False)
    unhashed_count = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    dependencies = relationship(
        "AgentSkillInventoryDependency", back_populates="inventory", cascade="all, delete-orphan",
        passive_deletes=True, order_by="AgentSkillInventoryDependency.position")

    def summary(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "skill_id": self.skill_id,
            "content_hash": self.content_hash,
            "format": self.format_version,
            "publisher_trust": self.publisher_trust,
            "signature_files": list(self.signature_files or []),
            "complete": bool(self.complete),
            "truncated": bool(self.truncated),
            "manifest_count": len(self.manifests or []),
            "dependency_count": self.dependency_count,
            "unpinned_count": self.unpinned_count,
            "unhashed_count": self.unhashed_count,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {**self.summary(), "manifests": list(self.manifests or []),
                "dependencies": [d.to_dict() for d in self.dependencies]}


class AgentSkillInventoryDependency(Base):
    __tablename__ = "agent_skill_inventory_dependencies"
    __table_args__ = (
        UniqueConstraint("inventory_id", "position", name="uq_skill_inventory_dependency_position"),
        CheckConstraint("ecosystem IN ('pypi','npm')", name="ck_skill_inventory_dependency_ecosystem"),
        CheckConstraint("scope IN ('runtime','optional','dev','build','peer')",
                        name="ck_skill_inventory_dependency_scope"),
        CheckConstraint("source_kind IN ('registry','vcs','url','path','workspace','alias')",
                        name="ck_skill_inventory_dependency_source_kind"),
        CheckConstraint("source_kind = 'registry' OR version_spec IS NULL",
                        name="ck_skill_inventory_dependency_no_url"),
        Index("ix_skill_inventory_dependency_package", "tenant_id", "ecosystem", "name"),
    )

    id = Column(String(255), primary_key=True, comment="skdd-<ULID>")
    inventory_id = Column(String(255), ForeignKey("agent_skill_dependency_inventories.id", ondelete="CASCADE"),
                          nullable=False)
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    position = Column(Integer, nullable=False, comment="The dependency's place in the inventory's order")
    ecosystem = Column(String(16), nullable=False)
    name = Column(String(214), nullable=False, comment="Normalised: PEP 503 (pypi), lower case (npm)")
    version_spec = Column(String(128), nullable=True,
                          comment="The declared or locked version (registry sources only; never a URL)")
    source_kind = Column(String(16), nullable=False)
    pinned = Column(Boolean, nullable=False, comment="Exactly one version, or a VCS reference to a full commit")
    hashed = Column(Boolean, nullable=False, comment="A --hash, a lockfile hash or an npm integrity")
    locked_by = Column(String(1024), nullable=True,
                       comment="The lockfile of the same directory that resolves this declaration")
    effectively_pinned = Column(Boolean, nullable=False)
    effectively_hashed = Column(Boolean, nullable=False)
    scope = Column(String(16), nullable=False)
    lockfile = Column(Boolean, nullable=False, comment="From a lockfile rather than a declaration")
    source_file = Column(String(1024), nullable=False)
    line = Column(Integer, nullable=True)

    inventory = relationship("AgentSkillDependencyInventory", back_populates="dependencies")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version_spec": self.version_spec,
            "source_kind": self.source_kind,
            "pinned": bool(self.pinned),
            "hashed": bool(self.hashed),
            "locked_by": self.locked_by,
            "effectively_pinned": bool(self.effectively_pinned),
            "effectively_hashed": bool(self.effectively_hashed),
            "scope": self.scope,
            "lockfile": bool(self.lockfile),
            "source_file": self.source_file,
            "line": self.line,
        }


skill_inventory_ddl.install_on_create(Base.metadata)
