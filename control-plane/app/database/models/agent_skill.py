# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Skill Model
Primary registry for Agent Skills following the agentskills.io specification.

Stores the parsed SKILL.md (its six Agent Skills fields and its body), the
canonical SKILL.md rendered from them (`skill_md`), and the version's gateway
settings (`gateway_config`), which are never keys of the specification's
`metadata` map (`app/services/agent_skill_format/`). Supports the spec's
progressive disclosure pattern: catalog returns frontmatter only, activation
loads the full SKILL.md body, deep context loads references/scripts on demand.

Integration points:
- ResourceGroup (many-to-many via resource_group_agent_skills)
- AgentSkillResource (one-to-many: references/ directory)
- AgentSkillScript (one-to-many: scripts/ directory)
- AgentSkillAsset (one-to-many: assets/ directory)
- AgentSkillExecution (one-to-many: audit trail)
- AgentSkillDependency (self-referential many-to-many: skill composition)
"""

import uuid
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, TYPE_CHECKING

from sqlalchemy import (
    text,
    Table, Column, String, Boolean, Integer, DateTime, Text, FetchedValue,
    Index, UniqueConstraint, ForeignKey, JSON, CheckConstraint, Enum as SQLEnum
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy import event, inspect as sa_inspect
from sqlalchemy.orm import relationship, validates, Mapped
from sqlalchemy.sql import func

from app.database.models.resource_mixins import ResourceAuthorshipMixin, ResourceVersionMixin
from app.database import Base
from app.database import skill_admission_ddl, skill_distribution_ddl, skill_lifecycle_ddl, skill_version_lock
from app.constants.agent_skill import SkillStatus, SkillDisclosureMode
from app.constants.agent_skill_provenance import GIT_DIGEST_PREFIX
from app.services.repository_identity import key_or_text
from app.services.agent_skill_format import gateway as skill_gateway
from app.services.agent_skill_format import names as skill_names
from app.services.agent_skill_format import sidecar as skill_sidecar
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format.diagnostics import FormatRefused

if TYPE_CHECKING:
    # Relationship annotations only (`Mapped[List["X"]]`): SQLAlchemy resolves
    # the names through its registry, and importing them here at run time would
    # be a cycle.
    from app.database.models.skill_source import SkillSource
    from app.database.models.resource_group import ResourceGroup
    from app.database.models.agent_skill_resource import AgentSkillResource
    from app.database.models.agent_skill_script import AgentSkillScript
    from app.database.models.agent_skill_asset import AgentSkillAsset
    from app.database.models.agent_skill_execution import AgentSkillExecution
    from app.database.models.agent_skill_dependency import AgentSkillDependency


# ============================================
# Association Table: ResourceGroup <-> AgentSkill
# ============================================
# Simple many-to-many link, same pattern as resource_group_llm_models
# and resource_group_server_configs. Governance (limits, approval,
# execution mode) lives on the ResourceGroup model.

resource_group_agent_skills = Table(
    'resource_group_agent_skills',
    Base.metadata,
    Column('id', String(255), primary_key=True, default=lambda: str(uuid.uuid4())),
    Column(
        'resource_group_id',
        String(255),
        ForeignKey('resource_groups.id', ondelete='CASCADE'),
        nullable=False
    ),
    Column(
        'agent_skill_id',
        String(255),
        ForeignKey('agent_skills.id', ondelete='CASCADE'),
        nullable=False
    ),
    Column(
        'created_at',
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    ),
    Column('created_by', String(255)),
    Column('limits', JSON(none_as_null=True), nullable=True, comment="Per-skill limits (execution). Effective = min(global, per_item)"),
    Column('governance', JSON(none_as_null=True), nullable=True, comment="Per-skill governance (execution_mode, approval_timeout). Effective = restrictive_merge(global, per_item)"),
    # Version pinning: a pinned assignment is the version a caller in the
    # group (and in the groups that inherit from it) reaches by the skill's
    # name, whatever else is assigned or selected. `pinned_skill_name` is the
    # pinned version's name, filled by the database (`skill_lifecycle_ddl`),
    # so one group pins at most one version of a name.
    Column('version_pinned', Boolean, nullable=False, default=False, server_default=text('false'),
           comment="This assignment pins its version: the group reaches the skill's name as exactly this version"),
    Column('pinned_skill_name', String(255), nullable=True,
           comment="The pinned version's skill name (set by the database); NULL unless version_pinned"),
    UniqueConstraint('resource_group_id', 'agent_skill_id', name='uq_group_agent_skill'),
    CheckConstraint('version_pinned = (pinned_skill_name IS NOT NULL)', name='ck_rgas_pinned_name'),
    Index('uix_rgas_one_pin_per_name', 'resource_group_id', 'pinned_skill_name', unique=True,
          postgresql_where=text('pinned_skill_name IS NOT NULL'),
          sqlite_where=text('pinned_skill_name IS NOT NULL')),
)


# ============================================
# AgentSkill Model
# ============================================

class AgentSkill(ResourceAuthorshipMixin, ResourceVersionMixin, Base):
    """
    Agent Skill registry entry

    Represents one version of one skill within a tenant. The six fields of
    the Agent Skills specification (agentskills/agentskills at
    83021e2be457a9b6679148719c1f6074f0ad975e) are columns, each checked on
    assignment by the one rule of the format (`agent_skill_format`):

    - name: 1-64 chars of a-z, 0-9 and '-', no '-' first or last, no '--'
    - description: 1-1024 chars
    - license (1-1024 chars), compatibility (1-500 chars), allowed_tools (a
      space-separated string, verbatim): optional strings
    - metadata: the specification's string-to-string map, the author's own

    `skill_md` is the canonical SKILL.md of those fields and the body,
    rendered on every write (`render_skill_md`): the bytes the export, the
    Portal and the content identity use.

    The gateway settings (`gateway_config`, schema in
    `agent_skill_format/gateway.py`): approval_required,
    required_mcp_servers, required_llm_models, oauth_scopes_required,
    rate_limit_tier, tags, category, icon_name, input_schema, parameters.

    Publishing lifecycle:
        DRAFT → VALIDATED → PUBLISHED → DEPRECATED → ARCHIVED
        A draft's or a validated version's content may change (an edit of a
        validated one returns it to draft). Leaving draft records the content
        manifest and hash; publishing fixes the content, and the database
        refuses any later change to the row's content or its files. A change
        is then a new version (a new row, copied from this one).
    """
    __tablename__ = "agent_skills"

    # =========================================================================
    # PRIMARY KEY & MULTI-TENANCY
    # =========================================================================

    id = Column(String(255), primary_key=True, comment="ULID format: skill-01J... (legacy: ask-01J...)")

    tenant_id = Column(
        String(255),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        comment="Tenant this skill belongs to"
    )

    # =========================================================================
    # AGENT SKILLS SPEC FIELDS
    # =========================================================================

    name = Column(
        String(64),
        nullable=False,
        comment="Skill name: 1-64 chars, lowercase a-z and hyphens (spec: directory name)"
    )

    description = Column(
        String(1024),
        nullable=False,
        comment="Human-readable description of what this skill does (spec: 1-1024 chars)"
    )

    license = Column(
        String(1024),
        nullable=True,
        comment="License name or the name of a bundled licence file (spec: optional; 1-1024 chars)"
    )

    compatibility = Column(
        Text,
        nullable=True,
        comment="Environment requirements (spec: optional string, 1-500 chars, checked on every write)"
    )

    allowed_tools = Column(
        Text,
        nullable=True,
        comment="Pre-approved tools, space-separated, as the author wrote them (spec: optional, experimental)"
    )

    # Tenant-wide default limit/policy posture for this skill (min-wins with each
    # Resource Group). Same shapes the RG skill forms use (skill_global_limits /
    # skill_global_governance). The Rust proxy folds these into the effective
    # (RG, skill) limits/governance with min-wins. Set via Resources → Skills →
    # skill edit → Limits / Policies.
    tenant_limits = Column(JSON(none_as_null=True), nullable=True)
    tenant_governance = Column(JSON(none_as_null=True), nullable=True)

    # The operator's declared price per invocation of this skill. A property
    # of the skill, not of a published version: a price change never
    # republishes the skill. Normalised by the control plane.
    pricing = Column(
        JSONB(none_as_null=True),
        nullable=True,
        comment=(
            "Declared price per invocation of this skill, in US dollars as normalised by the "
            "control plane (with the declared currency and amount beside it); NULL = unpriced"
        ),
    )

    # =========================================================================
    # SKILL.MD CONTENT (Progressive Disclosure Level 2)
    # =========================================================================

    skill_md_content = Column(
        Text,
        nullable=False,
        comment="The SKILL.md body: what follows the frontmatter's closing line, unchanged "
                "(spec recommends <5000 tokens)"
    )

    skill_md = Column(
        Text,
        nullable=True,
        comment="The canonical SKILL.md (frontmatter of the six spec fields, then the body), "
                "rendered by app/services/agent_skill_format/skill_md.py on every write: the bytes "
                "every export, the Portal and the content identity read. NULL only for a row of "
                "an earlier format that does not conform: a draft or archived, never served "
                "(ck_agent_skills_skill_md_when_servable).",
    )

    skill_sidecar = Column(
        Text,
        nullable=True,
        comment="The version's brutor.skill.yaml (its product settings), rendered by "
                "app/services/agent_skill_format/sidecar.py on every write, without the bundle_digest "
                "line an export appends. In the content identity. NULL only beside a NULL skill_md "
                "(ck_agent_skills_sidecar_when_servable).",
    )

    skill_md_hash = Column(
        String(64),
        nullable=False,
        comment="SHA-256 hash of skill_md_content for change detection and deduplication"
    )

    # =========================================================================
    # GATEWAY EXTENSIONS (via spec's metadata field)
    # =========================================================================

    skill_metadata = Column(
        "metadata",  # Actual column name in the database (matches spec field name)
        JSON(none_as_null=True),
        nullable=True,
        comment="The spec's metadata: a map of string keys to string values, the author's own. "
                "Never product policy (that is gateway_config). NULL: none.",
    )

    gateway_config = Column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
        comment="The version's gateway settings (approval_required, required_mcp_servers, "
                "required_llm_models, oauth_scopes_required, rate_limit_tier, tags, category, "
                "icon_name, input_schema, parameters), canonical "
                "(app/services/agent_skill_format/gateway.py). Part of the content.",
    )

    # =========================================================================
    # VERSIONING & LIFECYCLE
    # =========================================================================

    version = Column(
        String(50),
        nullable=False,
        default="1.0.0",
        comment="Semantic version (major.minor.patch)"
    )

    status = Column(
        SQLEnum(SkillStatus),
        nullable=False,
        default=SkillStatus.DRAFT,
        comment="Publishing lifecycle: draft → validated → published → deprecated → archived"
    )

    enabled = Column(
        Boolean,
        nullable=False,
        default=True,
        comment="Master switch — disabled skills are invisible to the catalog API"
    )

    # Whether run policies may rely on this skill's outputs as facts.
    trusted_fact_source = Column(
        Boolean, nullable=False, default=False, server_default="false",
        comment="The operator trusts this skill's outputs as facts run policies may rely on",
    )

    distribution_enabled = Column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
        comment="Standard distribution: when true, and while admission clears the version "
                "(agent_skill_distribution_clearances), callers who may use the skill may "
                "retrieve its complete files to run on their own host (the MCP Skills "
                "extension, the Portal's local install). Default off: governed remote "
                "execution only."
    )

    # =========================================================================
    # PROGRESSIVE DISCLOSURE
    # =========================================================================

    disclosure_mode = Column(
        SQLEnum(SkillDisclosureMode),
        nullable=False,
        default=SkillDisclosureMode.PROGRESSIVE,
        comment="How this skill is consumed over MCP: "
                "progressive (L1→L3, the only supported model path), "
                "execute (legacy one-shot, deprecated), or "
                "both (transition window). See SkillDisclosureMode.",
        server_default="PROGRESSIVE",
    )

    # =========================================================================
    # PUBLISHING AUDIT
    # =========================================================================

    # =========================================================================
    # CONTENT ADDRESSING (filled by the database: app/database/skill_version_lock.py)
    # =========================================================================

    egress_allowlist = Column(
        JSON,
        nullable=False,
        default=list,
        server_default=text("'[]'"),
        comment="Where this version's scripts may connect: a list of {host|cidr, ports}, "
                "canonical (app/services/agent_skill_egress.py). Empty: no network at all. "
                "Part of the content: fixed once the version is not a draft.",
    )

    risk_classes = Column(
        # None is SQL NULL (not declared), never the JSON value null.
        JSONB(none_as_null=True),
        nullable=True,
        comment="The version's declared tool-risk classes: NULL is not declared (unknown); "
                "otherwise a sorted list without duplicates of destructive, idempotent, "
                "open_world, read_only ([] is declared: none). Part of the content.",
    )

    content_manifest = Column(
        Text,
        nullable=True,
        server_default=FetchedValue(),
        server_onupdate=FetchedValue(),
        comment="The version's content manifest (brutor-skill-manifest 2, app/services/agent_skill_identity.py), computed by the "
                "database when the row leaves draft. NULL while a draft.",
    )

    content_hash = Column(
        String(64),
        nullable=True,
        server_default=FetchedValue(),
        server_onupdate=FetchedValue(),
        comment="SHA-256 (hex) of content_manifest: the version's identity, verified by the "
                "skill runner before it runs anything. NULL exactly while a draft.",
    )

    bundle_digest = Column(
        String(71),
        nullable=True,
        server_default=FetchedValue(),
        server_onupdate=FetchedValue(),
        comment="sha256:<hex> of the version's bundle listing (SKILL.md and every file, raw bytes): "
                "the portable digest every export and distribution of the version carries, and the "
                "manifest's bundle line. Computed by the database with content_hash; NULL exactly "
                "while a draft.",
    )

    # The files it was imported from, as they came (app/services/agent_skill_original.py).
    original_digest = Column(
        String(71),
        nullable=True,
        comment="sha256:<hex> of the files the version was imported from, as they came (before the frontmatter "
                "was written anew); NULL: not imported, or not known",
    )
    original_bundle_digest = Column(
        String(71),
        nullable=True,
        comment="The bundle digest our form of those files has: the original is this version's while it is its "
                "bundle_digest",
    )

    # How the version was made (app/constants/agent_skill_admission.py):
    # manual, zip, git or new_version (a copy; its lineage's origin is
    # agent_skill_provenance.lineage_origin), set by the write path that made
    # the row. The admission policy's rules are per lineage origin; the
    # database refuses any row but a `manual` one changing its origin
    # (app/database/skill_admission_ddl.py).
    origin_type = Column(
        String(16),
        nullable=False,
        default="manual",
        server_default="manual",
        comment="manual, zip, git or new_version (mcp reserved)",
    )

    # Every principal who wrote the version's content (its row or a file),
    # kept by app/services/agent_skill_admission/authorship.py: separation
    # of duties holds the publisher to none of them.
    content_authors = Column(
        JSON,
        nullable=False,
        default=list,
        server_default=text("'[]'"),
        comment="Who wrote the version's content (sorted names); a publisher under separation of duties is none of them",
    )

    published_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When this skill was published (status → PUBLISHED)"
    )

    published_by = Column(
        String(255),
        nullable=True,
        comment="Admin who published this skill"
    )

    deprecated_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When this skill was deprecated"
    )

    deprecation_reason = Column(
        Text,
        nullable=True,
        comment="Why this skill was deprecated (e.g. 'Superseded by query-sales-data v2.0.0')"
    )

    # Revocation (status REVOKED): why, by whom and when. Set together, once,
    # by the revocation; fixed afterwards (`skill_lifecycle_ddl`).
    revoked_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When this version was revoked (status → REVOKED); NULL unless revoked"
    )

    revoked_by = Column(
        String(255),
        nullable=True,
        comment="Who revoked this version; NULL unless revoked"
    )

    revocation_reason = Column(
        Text,
        nullable=True,
        comment="Why this version was revoked (required, shown to operators and on refusals); "
                "NULL unless revoked"
    )

    # =========================================================================
    # VALIDATION
    # =========================================================================

    validation_errors = Column(
        JSON,
        nullable=True,
        comment="List of validation errors from last validation attempt"
    )

    last_validated_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When this skill was last validated"
    )

    # =========================================================================
    # METRICS
    # =========================================================================

    execution_count = Column(
        Integer,
        nullable=False,
        default=0,
        comment="Total executions across all groups"
    )

    last_executed_at = Column(
        DateTime(timezone=True),
        nullable=True,
        comment="When this skill was last executed"
    )

    # =========================================================================
    # WORKFLOW (DAG-based orchestration)
    # =========================================================================

    workflow_definition = Column(
        JSON,
        nullable=True,
        comment="""Full workflow DAG definition (JSON-serialized WorkflowDefinition).
        Stores nodes, edges, variables, viewport state, and lifecycle status.
        Null when no workflow has been created for this skill.
        Published workflows are immutable — edits reset status to draft."""
    )

    workflow_executions = Column(
        JSON,
        nullable=True,
        comment="""List of workflow execution records (JSON array of WorkflowExecution).
        Stores execution history including per-node status, timing, and context.
        In production, consider migrating to a separate table for high-volume skills."""
    )

    # =========================================================================
    # AUDIT
    # =========================================================================

    # created_by / updated_by come from ResourceAuthorshipMixin — one
    # definition, stamped automatically on flush.

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False
    )

    # =========================================================================
    # SOURCE TRACKING — git-sourced skills
    # =========================================================================
    # Set on skills discovered by a SkillSource sync. Manual skills leave
    # all three NULL. On a re-sync, the ingest endpoint matches existing
    # rows by (source_repo_id, source_path) so the same skill discovered
    # at two different commits updates in-place instead of double-inserting.

    source_repo_id = Column(
        String(255),
        ForeignKey("skill_sources.id", ondelete="SET NULL"),
        nullable=True,
        comment=(
            "Skill source this skill was ingested from. NULL = manually "
            "authored. ON DELETE SET NULL orphans the skill as 'Manual' "
            "when the source registration is removed."
        ),
    )

    source_commit_sha = Column(
        String(64),
        nullable=True,
        comment="Commit SHA this version of the skill was indexed from",
    )

    source_path = Column(
        String(1024),
        nullable=True,
        comment="Path within the source repo (e.g. 'skills/incident-report/SKILL.md')",
    )

    # =========================================================================
    # PROVENANCE (app/services/agent_skill_provenance.py)
    # =========================================================================

    parent_version_id = Column(
        String(255),
        ForeignKey("agent_skills.id", ondelete="SET NULL", name="fk_agent_skills_parent_version_id"),
        nullable=True,
        comment="The version this one was made from (a new version); NULL for an original or when "
                "the parent was deleted. Fixed with the content.",
    )

    source_digest = Column(
        String(1200),
        nullable=True,
        comment="What the lineage was imported from: sha256:<hex> of the zip archive, or "
                "git:<commit>:<path of SKILL.md>. NULL for content written here. Integrity evidence, "
                "never publisher authentication. Fixed with the content.",
    )

    source_locator = Column(
        String(2048),
        nullable=True,
        comment="Where it was imported from, redacted (no credentials, no query, no fragment): "
                "zip:<file name> or the repository URL. Fixed with the content.",
    )

    source_repository = Column(
        String(1024),
        nullable=True,
        comment="The one key of the repository the lineage was synchronised from (host/owner/repository, "
                "lower case), which the block list compares; NULL for any other. Written from "
                "source_locator. Fixed with the content.",
    )

    verification_status = Column(
        String(16),
        nullable=False,
        default="unsigned",
        server_default="unsigned",
        comment="Whether a publisher signature was verified: unsigned (written here) or unknown "
                "(imported, publisher not verified); verified and invalid are reserved.",
    )

    # =========================================================================
    # RELATIONSHIPS
    # =========================================================================

    # Many-to-one: AgentSkill -> SkillSource (provenance)
    source_repo: Mapped[Optional["SkillSource"]] = relationship(
        "SkillSource",
        back_populates="skills",
        foreign_keys=[source_repo_id],
    )

    # Many-to-many: AgentSkill <-> ResourceGroup
    resource_groups: Mapped[List["ResourceGroup"]] = relationship(
        "ResourceGroup",
        secondary="resource_group_agent_skills",
        back_populates="agent_skills",
        lazy="dynamic"
    )

    # One-to-many: AgentSkill -> AgentSkillResource (references/ directory)
    resources: Mapped[List["AgentSkillResource"]] = relationship(
        "AgentSkillResource",
        back_populates="skill",
        cascade="all, delete-orphan",
        # The database deletes a skill's files (ON DELETE CASCADE): the
        # version lock refuses deleting them one by one from a version
        # that is not a draft.
        passive_deletes=True,
        lazy="dynamic"
    )

    # One-to-many: AgentSkill -> AgentSkillScript (scripts/ directory)
    scripts: Mapped[List["AgentSkillScript"]] = relationship(
        "AgentSkillScript",
        back_populates="skill",
        cascade="all, delete-orphan",
        # The database deletes a skill's files (ON DELETE CASCADE): the
        # version lock refuses deleting them one by one from a version
        # that is not a draft.
        passive_deletes=True,
        lazy="dynamic"
    )

    # One-to-many: AgentSkill -> AgentSkillAsset (assets/ directory)
    assets: Mapped[List["AgentSkillAsset"]] = relationship(
        "AgentSkillAsset",
        back_populates="skill",
        cascade="all, delete-orphan",
        # The database deletes a skill's files (ON DELETE CASCADE): the
        # version lock refuses deleting them one by one from a version
        # that is not a draft.
        passive_deletes=True,
        lazy="dynamic"
    )

    # One-to-many: AgentSkill -> AgentSkillExecution
    executions: Mapped[List["AgentSkillExecution"]] = relationship(
        "AgentSkillExecution",
        back_populates="skill",
        lazy="dynamic",
        foreign_keys="AgentSkillExecution.skill_id"
    )

    # Self-referential many-to-many via AgentSkillDependency
    # Skills this skill depends on
    dependencies: Mapped[List["AgentSkillDependency"]] = relationship(
        "AgentSkillDependency",
        back_populates="parent_skill",
        cascade="all, delete-orphan",
        foreign_keys="AgentSkillDependency.parent_skill_id",
        lazy="dynamic"
    )

    # Skills that depend on this skill
    dependents: Mapped[List["AgentSkillDependency"]] = relationship(
        "AgentSkillDependency",
        back_populates="dependency_skill",
        foreign_keys="AgentSkillDependency.dependency_skill_id",
        lazy="dynamic"
    )

    # =========================================================================
    # INDEXES
    # =========================================================================

    __table_args__ = (
        # Primary catalog query: "Get all active published skills for tenant"
        Index('ix_agent_skills_tenant_enabled_status',
              'tenant_id', 'enabled', 'status'),

        # Fan-out lookup by source repo, the same index the migration creates.
        Index('ix_agent_skills_source_repo_id', 'source_repo_id'),

        # A version's children (new versions made from it).
        Index('ix_agent_skills_parent_version_id', 'parent_version_id'),

        # The versions of a repository (the block list), of a content hash and of the same files.
        Index('ix_agent_skills_tenant_source_repository', 'tenant_id', 'source_repository',
              postgresql_where=text('source_repository IS NOT NULL'), sqlite_where=text('source_repository IS NOT NULL'),
              postgresql_ops={'source_repository': 'text_pattern_ops'}),
        Index('ix_agent_skills_tenant_content_hash', 'tenant_id', 'content_hash'),
        Index('ix_agent_skills_tenant_bundle_digest', 'tenant_id', 'bundle_digest'),
        Index('ix_agent_skills_tenant_original_digest', 'tenant_id', 'original_digest',
              postgresql_where=text('original_digest IS NOT NULL'), sqlite_where=text('original_digest IS NOT NULL')),
        CheckConstraint(
            "(original_digest IS NULL) = (original_bundle_digest IS NULL) AND (original_digest IS NULL OR "
            "(original_digest ~ '^sha256:[0-9a-f]{64}$' AND original_bundle_digest ~ '^sha256:[0-9a-f]{64}$'))",
            name='ck_agent_skills_original_digest').ddl_if(dialect='postgresql'),

        # Unique skill name per tenant (enforces one active name, version-independent)
        UniqueConstraint('tenant_id', 'name', 'version',
                         name='uix_agent_skills_tenant_name_version'),

        # Name lookup within tenant
        Index('ix_agent_skills_tenant_name', 'tenant_id', 'name'),

        # Version queries: "Get all versions of a skill"
        Index('ix_agent_skills_tenant_name_status',
              'tenant_id', 'name', 'status'),

        # Content deduplication across tenants
        Index('ix_agent_skills_hash', 'skill_md_hash'),

        # Audit and chronological queries
        Index('ix_agent_skills_tenant_created', 'tenant_id', 'created_at'),

        # Execution tracking
        Index('ix_agent_skills_tenant_last_executed', 'tenant_id', 'last_executed_at'),

        CheckConstraint(
            "origin_type IN ('manual', 'zip', 'git', 'new_version')",
            name='ck_agent_skills_origin_type',
        ),
        CheckConstraint(
            "pricing IS NULL OR jsonb_typeof(pricing) = 'object'",
            name='ck_agent_skills_pricing',
        ).ddl_if(dialect='postgresql'),

        # A revoked version states why, by whom and when; no other carries
        # a revocation.
        CheckConstraint(
            "(status::text = 'REVOKED') = (revoked_at IS NOT NULL)",
            name='ck_agent_skills_revoked_when',
        ).ddl_if(dialect='postgresql'),
        CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by IS NULL) AND (revoked_at IS NULL) = (revocation_reason IS NULL) "
            "AND (revocation_reason IS NULL OR btrim(revocation_reason) <> '')",
            name='ck_agent_skills_revocation_stated',
        ).ddl_if(dialect='postgresql'),

        {
            'comment': 'Agent Skills registry following agentskills.io specification'
        }
    )

    # =========================================================================
    # VALIDATION
    # =========================================================================

    @validates('name')
    def validate_name(self, key, value):
        """The one name rule (`agent_skill_format/names.py`)."""
        return skill_names.validate_name(value)

    @validates('description', 'license', 'compatibility', 'allowed_tools')
    def validate_spec_text(self, key, value):
        """The specification's rules for a text field; None is absent
        (description is required)."""
        if value is None and key != 'description':
            return None
        field = 'allowed-tools' if key == 'allowed_tools' else key
        found = [d for d in skill_md_format.field_diagnostics(self._fields_with(**{key: value}))
                 if d.field == field]
        if found:
            raise ValueError(" ".join(d.message for d in found))
        return value

    @validates('skill_metadata')
    def validate_metadata(self, key, value):
        """The specification's metadata: a string-to-string map ({} is none)."""
        if value is None or value == {}:
            return None
        found = [d for d in skill_md_format.field_diagnostics(self._fields_with(metadata=value))
                 if d.field == 'metadata']
        if found:
            raise ValueError(" ".join(d.message for d in found))
        return dict(value)

    @validates('gateway_config')
    def validate_gateway_config(self, key, value):
        try:
            return skill_gateway.canonical(value)
        except skill_gateway.GatewayConfigRefused as e:
            raise ValueError(str(e)) from None

    @validates('skill_md_content')
    def validate_body(self, key, value):
        found = skill_md_format.body_diagnostics(value)
        if found:
            raise ValueError(" ".join(d.message for d in found))
        return value

    @validates('version')
    def validate_version(self, key, value):
        """major.minor.patch (`agent_skill_format/sidecar.py`)."""
        if not value:
            return skill_sidecar.DEFAULT_VERSION
        return skill_sidecar.validate_version(value)

    def _fields_with(self, **override) -> "skill_md_format.SkillFields":
        """The six fields as they are, with `override` (one field being set);
        an unset required field reads as a valid placeholder, so a check of
        one field reports that field only."""
        values = {
            'name': self.__dict__.get('name') or 'x',
            'description': self.__dict__.get('description') or 'x',
            'license': self.__dict__.get('license'),
            'compatibility': self.__dict__.get('compatibility'),
            'metadata': self.__dict__.get('skill_metadata'),
            'allowed_tools': self.__dict__.get('allowed_tools'),
        }
        for k, v in override.items():
            values['metadata' if k == 'skill_metadata' else k] = v
        return skill_md_format.SkillFields(**values)

    def spec_fields(self) -> "skill_md_format.SkillFields":
        """The row's six Agent Skills fields."""
        return skill_md_format.SkillFields(
            name=self.name,
            description=self.description,
            license=self.license,
            compatibility=self.compatibility,
            metadata=self.skill_metadata or None,
            allowed_tools=self.allowed_tools,
        )

    def render_skill_md(self) -> Optional[str]:
        """The canonical SKILL.md of the row's fields and body, or None when
        they do not conform (a row of an earlier format)."""
        try:
            return skill_md_format.render_skill_md(self.spec_fields(), self.skill_md_content)
        except (FormatRefused, TypeError, AttributeError):
            return None

    def render_sidecar(self) -> Optional[str]:
        """The stored `brutor.skill.yaml` of the row's settings, or None when
        the row has no canonical SKILL.md (a row of an earlier format) or its
        settings do not render."""
        if self.render_skill_md() is None:
            return None
        try:
            return skill_sidecar.render_sidecar(self.settings())
        except (FormatRefused, ValueError, TypeError, AttributeError, KeyError):
            return None

    def settings(self) -> "skill_sidecar.SkillSettings":
        """The version's product settings, as `brutor.skill.yaml` carries them."""
        mode = self.disclosure_mode
        if not isinstance(mode, SkillDisclosureMode):
            mode = SkillDisclosureMode(mode) if mode else SkillDisclosureMode.PROGRESSIVE
        return skill_sidecar.SkillSettings(
            version=self.version,
            disclosure_mode=mode,
            risk_classes=None if self.risk_classes is None else list(self.risk_classes),
            egress_allowlist=list(self.egress_allowlist or []),
            gateway=dict(self.gateway_config or {}),
        )

    # =========================================================================
    # LIFECYCLE METHODS
    # =========================================================================

    def validate_for_publishing(self) -> List[str]:
        """
        Validate skill is ready for publishing: the Agent Skills format's
        every rule (`agent_skill_format`), the version and the canonical
        SKILL.md.

        Returns:
            List of validation error strings (empty = valid)
        """
        errors = [d.message for d in skill_md_format.field_diagnostics(self.spec_fields())]
        errors += [d.message for d in skill_md_format.body_diagnostics(self.skill_md_content)]
        if not self.skill_md_hash:
            errors.append("SKILL.md content hash is required")
        problem = skill_sidecar.version_problem(self.version)
        if problem:
            errors.append(problem[0].upper() + problem[1:])
        try:
            skill_gateway.canonical(self.gateway_config)
        except skill_gateway.GatewayConfigRefused as e:
            errors.append(str(e))
        if not errors and self.render_skill_md() != self.skill_md:
            errors.append("The canonical SKILL.md is not current; save the skill again")
        if not errors and self.render_sidecar() != self.skill_sidecar:
            errors.append("The canonical brutor.skill.yaml is not current; save the skill again")
        return errors

    @property
    def is_fixed(self) -> bool:
        """A published, deprecated or archived version's content (row and
        files) is fixed: a change is a new version. The database refuses the
        change too (app/database/skill_version_lock.py)."""
        return self.status in (SkillStatus.PUBLISHED, SkillStatus.DEPRECATED, SkillStatus.ARCHIVED,
                               SkillStatus.REVOKED)

    def content_edited(self) -> bool:
        """An edit of a validated version's content returns it to draft (its
        validation was of the content it had). True when it did."""
        if self.status != SkillStatus.VALIDATED:
            return False
        self.status = SkillStatus.DRAFT
        self.validation_errors = None
        self.last_validated_at = None
        return True

    def publish(self, published_by: str) -> None:
        """Transition skill to PUBLISHED status. `enabled` is kept as the
        administrator set it: a skill published disabled is not served
        until it is turned on."""
        if self.status not in (SkillStatus.DRAFT, SkillStatus.VALIDATED):
            raise ValueError(
                f"Cannot publish skill in '{self.status.value}' status. "
                f"Must be 'draft' or 'validated'."
            )
        if self.status == SkillStatus.DRAFT:
            # What is published is what was validated: a draft is validated
            # in the same step (a validated one was, and the database checks
            # its content still has the hash it was validated with).
            errors = self.validate_for_publishing()
            if errors:
                raise ValueError("Cannot publish: " + "; ".join(errors))
            self.validation_errors = None
            self.last_validated_at = datetime.now(timezone.utc)
        self.status = SkillStatus.PUBLISHED
        self.published_at = datetime.now(timezone.utc)
        self.published_by = published_by

    def deprecate(self, reason: str, deprecated_by: str) -> None:
        """Transition skill to DEPRECATED status"""
        if self.status != SkillStatus.PUBLISHED:
            raise ValueError("Can only deprecate published skills")
        self.status = SkillStatus.DEPRECATED
        self.deprecated_at = datetime.now(timezone.utc)
        self.deprecation_reason = reason
        self.updated_by = deprecated_by

    def archive(self) -> None:
        """Transition skill to ARCHIVED status (fully disabled). A revoked
        version stays revoked."""
        if self.status == SkillStatus.REVOKED:
            raise ValueError("A revoked version cannot be archived: revocation is final")
        self.status = SkillStatus.ARCHIVED
        self.enabled = False

    def revoke(self, reason: str, revoked_by: str) -> None:
        """Transition a version that was served (published, deprecated or
        archived) to REVOKED, with its reason. Final: nothing leaves REVOKED
        (the database refuses it too, `skill_lifecycle_ddl`)."""
        from app.constants.agent_skill import REVOCABLE_STATUSES, REVOCATION_REASON_MAX_LENGTH

        reason = (reason or "").strip()
        if not reason:
            raise ValueError("A revocation states its reason")
        if len(reason) > REVOCATION_REASON_MAX_LENGTH:
            raise ValueError(f"The reason is longer than {REVOCATION_REASON_MAX_LENGTH} characters")
        if self.status == SkillStatus.REVOKED:
            raise ValueError("This version is already revoked")
        if self.status not in REVOCABLE_STATUSES:
            raise ValueError(
                f"Cannot revoke a version in '{self.status.value}' status: only a published, deprecated "
                "or archived version was served. Edit or delete a draft instead."
            )
        self.status = SkillStatus.REVOKED
        self.revoked_at = datetime.now(timezone.utc)
        self.revoked_by = revoked_by
        self.revocation_reason = reason

    def record_execution(self) -> None:
        """Increment execution counter"""
        self.execution_count += 1
        self.last_executed_at = datetime.now(timezone.utc)

    # =========================================================================
    # METADATA HELPERS
    # =========================================================================

    def get_gateway_value(self, key: str, default: Any = None) -> Any:
        """A gateway setting of this version (`gateway_config`)."""
        return (self.gateway_config or {}).get(key, default)

    def get_required_mcp_servers(self) -> List[str]:
        """Get list of required MCP server config IDs"""
        return self.get_gateway_value("required_mcp_servers", [])

    def get_required_llm_models(self) -> List[str]:
        """Get list of required LLM model/routing group IDs"""
        return self.get_gateway_value("required_llm_models", [])

    def get_tags(self) -> List[str]:
        """Get categorization tags"""
        return self.get_gateway_value("tags", [])

    def is_approval_required(self) -> bool:
        """Check if this skill requires approval by default"""
        return bool(self.get_gateway_value("approval_required", False))

    # =========================================================================
    # WORKFLOW HELPERS
    # =========================================================================

    def has_workflow(self) -> bool:
        """Check if this skill has a workflow definition"""
        return self.workflow_definition is not None

    def get_workflow_status(self) -> Optional[str]:
        """Get the workflow lifecycle status (draft/validated/published)"""
        if not self.workflow_definition:
            return None
        return self.workflow_definition.get("status")

    def get_workflow_node_count(self) -> int:
        """Get the number of nodes in the workflow"""
        if not self.workflow_definition:
            return 0
        return len(self.workflow_definition.get("nodes", []))

    def get_workflow_execution_count(self) -> int:
        """Get the number of workflow executions"""
        if not self.workflow_executions:
            return 0
        return len(self.workflow_executions)

    # =========================================================================
    # QUERY HELPERS
    # =========================================================================

    def get_group_ids(self) -> List[str]:
        """Get list of resource group IDs this skill is assigned to"""
        return [g.id for g in self.resource_groups]

    def get_resource_filenames(self) -> List[str]:
        """Get list of reference filenames"""
        return [r.filename for r in self.resources]

    def get_script_filenames(self) -> List[str]:
        """Get list of script filenames"""
        return [s.filename for s in self.scripts]

    def get_asset_filenames(self) -> List[str]:
        """Get list of asset filenames"""
        return [a.filename for a in self.assets]

    def get_dependency_skill_ids(self) -> List[str]:
        """Get list of skill IDs this skill depends on"""
        return [d.dependency_skill_id for d in self.dependencies]

    def build_manifest(self) -> Dict[str, Any]:
        """
        Progressive disclosure L2 manifest.

        The version-pinned inventory of everything this skill exposes at L3 —
        the source of truth the `skills__load` response advertises and the L3
        allowlist (`skills__read_resource` / `skills__run_script` /
        `skills__render_template`) enforces. Derived from the child tables so it
        cannot drift from what is actually stored. Disabled scripts are omitted
        (they can never be run). Requires resources/scripts/assets to be loaded.
        """
        def _enum(v):
            return v.value if hasattr(v, "value") else v

        return {
            "resources": [
                {
                    "path": r.filename,
                    "kind": _enum(r.resource_type),
                    "mime": r.mime_type,
                    "bytes": r.size_bytes,
                }
                for r in self.resources
            ],
            "scripts": [
                {
                    "name": s.filename,
                    "language": _enum(s.language),
                    "execution_mode": _enum(s.execution_mode),
                    "args_schema": s.args_schema,
                    "description": s.description,
                }
                for s in self.scripts
                if _enum(s.execution_mode) != "disabled"
            ],
            "templates": [
                {
                    "name": a.filename,
                    "kind": _enum(a.asset_type),
                    "mime": a.mime_type,
                    "vars_schema": a.vars_schema,
                    "description": a.description,
                }
                for a in self.assets
            ],
        }

    # =========================================================================
    # SERIALIZATION
    # =========================================================================

    def to_catalog_dict(self) -> Dict[str, Any]:
        """
        Progressive disclosure Level 1: Catalog entry

        Returns minimal metadata for skill discovery.
        Agents use this to decide whether to activate the skill.
        ~50-100 tokens per skill.
        """
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "status": self.status.value if isinstance(self.status, SkillStatus) else self.status,
            "license": self.license,
            "tags": self.get_tags(),
            "category": self.get_gateway_value("category"),
            "icon_name": self.get_gateway_value("icon_name"),
            "approval_required": self.is_approval_required(),
            "compatibility": self.compatibility,
            "execution_count": self.execution_count,
            "has_workflow": self.has_workflow(),
            "disclosure_mode": (
                self.disclosure_mode.value
                if isinstance(self.disclosure_mode, SkillDisclosureMode)
                else self.disclosure_mode
            ),
        }

    def to_activation_dict(self) -> Dict[str, Any]:
        """
        Progressive disclosure Level 2: Full SKILL.md content

        Returns the full skill body for agent context injection.
        Up to ~5000 tokens.
        """
        data = self.to_catalog_dict()
        data.update({
            "skill_md_content": self.skill_md_content,
            "allowed_tools": self.allowed_tools,
            "resource_filenames": self.get_resource_filenames(),
            "script_filenames": self.get_script_filenames(),
            "asset_filenames": self.get_asset_filenames(),
            "dependency_skill_ids": self.get_dependency_skill_ids(),
        })
        return data

    def pricing_fields(self) -> Dict[str, Any]:
        """The price as declared (`pricing`) and as stored (`pricing_normalised`)."""
        from app.services.pricing import skill_pricing, table_fields

        return table_fields("pricing", self.pricing, skill_pricing.declared_view)

    def to_dict(self, include_content: bool = False) -> Dict[str, Any]:
        """
        Full dictionary for admin API responses

        Args:
            include_content: Whether to include SKILL.md body (large)
        """
        data = {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "status": self.status.value if isinstance(self.status, SkillStatus) else self.status,
            "enabled": self.enabled,
            "distribution_enabled": self.distribution_enabled,
            "trusted_fact_source": bool(self.trusted_fact_source),
            "disclosure_mode": (
                self.disclosure_mode.value
                if isinstance(self.disclosure_mode, SkillDisclosureMode)
                else self.disclosure_mode
            ),
            "license": self.license,
            "compatibility": self.compatibility,
            "allowed_tools": self.allowed_tools,
            "tenant_limits": self.tenant_limits,
            "tenant_governance": self.tenant_governance,
            **self.pricing_fields(),
            "metadata": self.skill_metadata,
            "gateway_config": dict(self.gateway_config or {}),
            "skill_md_hash": self.skill_md_hash,
            "egress_allowlist": list(self.egress_allowlist or []),
            "risk_classes": None if self.risk_classes is None else list(self.risk_classes),
            "content_hash": self.content_hash,
            "bundle_digest": self.bundle_digest,
            "original_digest": self.original_digest if self.original_bundle_digest == self.bundle_digest else None,
            "parent_version_id": self.parent_version_id,
            "source_digest": self.source_digest,
            "source_locator": self.source_locator,
            "source_repository": self.source_repository,
            "verification_status": self.verification_status,
            "origin_type": self.origin_type,
            "content_authors": list(self.content_authors or []),
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "published_by": self.published_by,
            "deprecated_at": self.deprecated_at.isoformat() if self.deprecated_at else None,
            "deprecation_reason": self.deprecation_reason,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "revoked_by": self.revoked_by,
            "revocation_reason": self.revocation_reason,
            "validation_errors": self.validation_errors,
            "last_validated_at": self.last_validated_at.isoformat() if self.last_validated_at else None,
            "execution_count": self.execution_count,
            "last_executed_at": self.last_executed_at.isoformat() if self.last_executed_at else None,
            "group_ids": self.get_group_ids(),
            "resource_filenames": self.get_resource_filenames(),
            "script_filenames": self.get_script_filenames(),
            "asset_filenames": self.get_asset_filenames(),
            "created_by": self.created_by,
            "updated_by": self.updated_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "has_workflow": self.has_workflow(),
            "workflow_status": self.get_workflow_status(),
        }

        if include_content:
            data["skill_md_content"] = self.skill_md_content
            data["skill_md"] = self.skill_md
            data["skill_sidecar"] = self.skill_sidecar
            data["content_manifest"] = self.content_manifest

        return data

    def get_summary(self) -> Dict[str, Any]:
        """Get skill summary without content or metadata details"""
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "status": self.status.value if isinstance(self.status, SkillStatus) else self.status,
            "enabled": self.enabled,
            "execution_count": self.execution_count,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<AgentSkill(id='{self.id}', name='{self.name}', "
            f"version='{self.version}', status='{self.status}')>"
        )


# The canonical SKILL.md follows the fields and the body on every write: one
# renderer (`agent_skill_format/skill_md.py`), the bytes every reader serves.
# (`skill_md` itself too: nothing sets it but the renderer.)
_SKILL_MD_SOURCES = ("name", "description", "license", "compatibility", "skill_metadata",
                     "allowed_tools", "skill_md_content", "skill_md")


# The sidecar likewise follows the settings (and SKILL.md, whose absence it shares).
_SIDECAR_SOURCES = _SKILL_MD_SOURCES + ("version", "disclosure_mode", "risk_classes", "egress_allowlist",
                                        "gateway_config", "skill_sidecar")


def _name_repository(target: AgentSkill) -> None:
    """`source_repository` follows the locator of a synchronised lineage."""
    from_git = (target.source_digest or "").startswith(GIT_DIGEST_PREFIX)
    target.source_repository = key_or_text(target.source_locator or "") if from_git else None


def _render_on_insert(_mapper, _connection, target: AgentSkill) -> None:
    _name_repository(target)
    target.skill_md = target.render_skill_md()
    target.skill_sidecar = target.render_sidecar()


def _render_on_update(_mapper, _connection, target: AgentSkill) -> None:
    state = sa_inspect(target)
    if any(state.attrs[attr].history.has_changes() for attr in _SKILL_MD_SOURCES):
        target.skill_md = target.render_skill_md()
    if any(state.attrs[attr].history.has_changes() for attr in _SIDECAR_SOURCES):
        target.skill_sidecar = target.render_sidecar()
    if any(state.attrs[attr].history.has_changes() for attr in ("source_digest", "source_locator",
                                                                "source_repository")):
        _name_repository(target)


event.listen(AgentSkill, "before_insert", _render_on_insert)
event.listen(AgentSkill, "before_update", _render_on_update)


# The version lock: the content of a version that is not a draft is fixed by
# the database, in a schema built from the models as in one built from the
# revisions.
skill_version_lock.install_on_create(Base.metadata)
skill_admission_ddl.install_on_create(Base.metadata)
# Revocation, version pins and the active version (`skill_lifecycle_ddl`).
skill_lifecycle_ddl.install_on_create(Base.metadata)
# Distribution clearances forgotten when their inputs change (`skill_distribution_ddl`).
skill_distribution_ddl.install_on_create(Base.metadata)
