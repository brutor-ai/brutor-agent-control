# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Policy-as-Code tables (the Enterprise Edition's `policy_as_code` feature).

A **policy bundle** is a named, versioned, scoped set of `ai.brutor/config/v1`
documents: the same documents the Declarative Configuration API plans and
applies (`app/services/config_as_code/`), applied through its engine as the
stack of the bundle's name. What a bundle adds is kept here:

- `PolicyBundle`: the bundle, unique by name in its tenant, with its scope
  (a resource group whose subtree its documents may govern, or none: the
  whole tenant) and the version in force.
- `PolicyBundleVersion`: every version, immutable once written: the
  documents as they were applied, their digest, how the version came to be
  (an apply, or a rollback to an earlier version's documents), who applied
  it, from where, and what the apply did.
- `PolicyTemplate`: documents to start a bundle from, the product's
  (`is_system`) and a tenant's own.

The documents never hold a secret: a secret is a `secretRef` the client
resolves at every apply (and a rollback is an apply), so the tables need no
sealing.
"""

from typing import Any, Dict

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.constants.policy import PolicyBundleAction, PolicyBundleSource, PolicyTemplateCategory
from app.database import Base


def _iso(value) -> Any:
    return value.isoformat() if value else None


class PolicyBundle(Base):
    """A named, scoped policy bundle; its versions are `PolicyBundleVersion`."""

    __tablename__ = "policy_bundles"

    id = Column(String(255), primary_key=True, comment="pb-<ULID>")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        comment="Tenant this bundle belongs to",
    )
    name = Column(
        String(63), nullable=False,
        comment="The bundle's name, unique in its tenant; also the name of the configuration stack it applies as",
    )
    description = Column(Text, nullable=True, comment="What the bundle governs")
    labels = Column(JSON, nullable=True, comment="Labels of the bundle (not of its documents)")
    scope_group_id = Column(
        String(255), ForeignKey("resource_groups.id", ondelete="CASCADE"), nullable=True,
        comment="The resource group whose subtree the documents may govern; null: the whole tenant",
    )
    active_version = Column(Integer, nullable=True, comment="The version in force; null before the first apply")
    latest_version = Column(Integer, nullable=False, default=0, comment="The highest version written")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_by = Column(String(255), nullable=True, comment="Who applied the first version")
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    versions = relationship(
        "PolicyBundleVersion", back_populates="bundle", cascade="all, delete-orphan", lazy="dynamic",
        order_by="PolicyBundleVersion.version",
    )
    scope_group = relationship("ResourceGroup", foreign_keys=[scope_group_id], lazy="selectin")

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_policy_bundles_tenant_name"),
        Index("ix_policy_bundles_tenant_scope", "tenant_id", "scope_group_id"),
        CheckConstraint("latest_version >= 0", name="ck_policy_bundles_latest_version"),
        CheckConstraint(
            "active_version IS NULL OR (active_version >= 1 AND active_version <= latest_version)",
            name="ck_policy_bundles_active_version",
        ),
        {"comment": "Policy bundles: named, scoped sets of ai.brutor/config/v1 documents"},
    )

    def __repr__(self) -> str:
        return f"<PolicyBundle(name={self.name!r}, tenant={self.tenant_id!r}, active={self.active_version})>"


class PolicyBundleVersion(Base):
    """One version of a bundle: the documents it applied, immutable."""

    __tablename__ = "policy_bundle_versions"

    id = Column(String(255), primary_key=True, comment="pbv-<ULID>")
    tenant_id = Column(String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    bundle_id = Column(String(255), ForeignKey("policy_bundles.id", ondelete="CASCADE"), nullable=False)
    version = Column(Integer, nullable=False, comment="1, 2, ... per bundle")
    documents = Column(JSON, nullable=False, comment="The ai.brutor/config/v1 documents, as applied (no secret values)")
    documents_digest = Column(
        String(80), nullable=False, comment="sha256: of the JCS of the documents, in the order applied",
    )
    plan_digest = Column(String(80), nullable=False, comment="The digest of the plan the engine applied")
    action = Column(String(16), nullable=False, comment="apply, or rollback (an earlier version's documents)")
    rollback_of = Column(Integer, nullable=True, comment="For a rollback: the version whose documents it applied")
    summary = Column(JSON, nullable=False, comment="What the apply did: counts by action")
    message = Column(Text, nullable=True, comment="Why: the change's note (a commit subject, a ticket)")
    source = Column(String(16), nullable=False, comment="api, ci_cd, admin_ui or cli")
    source_ref = Column(String(500), nullable=True, comment="A git commit, a pipeline run: where the documents came from")
    applied_at = Column(DateTime(timezone=True), nullable=False)
    applied_by = Column(String(255), nullable=False)
    channel = Column(String(32), nullable=True, comment="The channel of the request (console, cli, api)")

    bundle = relationship("PolicyBundle", back_populates="versions")

    __table_args__ = (
        UniqueConstraint("bundle_id", "version", name="uq_policy_bundle_versions_version"),
        Index("ix_policy_bundle_versions_tenant", "tenant_id"),
        CheckConstraint("version >= 1", name="ck_policy_bundle_versions_version"),
        CheckConstraint(
            "action IN (" + ", ".join(f"'{a.value}'" for a in PolicyBundleAction) + ")",
            name="ck_policy_bundle_versions_action",
        ),
        CheckConstraint(
            "(action = 'rollback') = (rollback_of IS NOT NULL)", name="ck_policy_bundle_versions_rollback_of",
        ),
        CheckConstraint(
            "source IN (" + ", ".join(f"'{s.value}'" for s in PolicyBundleSource) + ")",
            name="ck_policy_bundle_versions_source",
        ),
        {"comment": "The versions of the policy bundles, immutable"},
    )

    def __repr__(self) -> str:
        return f"<PolicyBundleVersion(bundle={self.bundle_id!r}, version={self.version}, action={self.action!r})>"


class PolicyTemplate(Base):
    """Documents to start a bundle from. System templates (`is_system`) are
    seeded at install and offered to every tenant; a tenant's own are its."""

    __tablename__ = "policy_templates"

    id = Column(String(255), primary_key=True, comment="pt-<ULID>")
    name = Column(String(255), nullable=False, comment="Template name (unique within its tenant, or among the system's)")
    description = Column(Text, nullable=True)
    category = Column(String(100), nullable=False, comment="compliance, security, cost, development")
    tags = Column(JSON, nullable=True, comment="Searchable tags")
    documents = Column(JSON, nullable=False, comment="The ai.brutor/config/v1 documents of the template")
    is_system = Column(Boolean, nullable=False, default=True, comment="Offered to every tenant")
    tenant_id = Column(
        String(255), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True,
        comment="Null for system templates",
    )
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    __table_args__ = (
        UniqueConstraint("name", "tenant_id", name="uq_policy_template_name_tenant"),
        # One of the four categories (`PolicyTemplateCategory`).
        CheckConstraint(
            "category IN (" + ", ".join(f"'{c.value}'" for c in PolicyTemplateCategory) + ")",
            name="ck_policy_templates_category",
        ),
        Index("ix_policy_templates_category", "category"),
        Index("ix_policy_templates_system", "is_system"),
        {"comment": "Templates of policy bundles"},
    )

    def to_dict(self, include_documents: bool = False) -> Dict[str, Any]:
        data = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "tags": self.tags,
            "is_system": self.is_system,
            "tenant_id": self.tenant_id,
            "created_at": _iso(self.created_at),
            "updated_at": _iso(self.updated_at),
        }
        if include_documents:
            data["documents"] = self.documents
        return data

    def __repr__(self) -> str:
        return f"<PolicyTemplate(name={self.name!r}, category={self.category!r}, is_system={self.is_system})>"
