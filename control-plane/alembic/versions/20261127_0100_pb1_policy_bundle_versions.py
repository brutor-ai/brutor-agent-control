# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Policy bundles are named, versioned, scoped sets of ai.brutor/config/v1 documents.

A policy bundle (the Enterprise Edition's Policy-as-Code) no longer holds a
YAML document of its own format: it is applied through the Declarative
Configuration API's engine, as the configuration stack of its name.

* `policy_bundles` is one row per bundle, unique by name in its tenant,
  with its scope (a resource group, or none: the whole tenant) and the
  version in force; it was one row per applied document.
* `policy_bundle_versions` (new): every version, immutable: the documents
  as applied, their digest, the plan's digest, apply or rollback (and of
  which version), what the apply did, why, from where, by whom.
* `policy_bundle_events` is dropped: the versions are the bundle's history,
  and the administrators' audit log records every apply.
* `policy_templates.yaml_content` becomes `documents` (the template's
  ai.brutor/config/v1 documents, JSON).
* The enum types `policybundlestatus` and `policyeventtype` are dropped.

The documents hold no secret value (a secret is a reference the client
resolves at each apply), so nothing in these tables is sealed.

No data is migrated: an installation starts from scratch. The product's
templates are seeded again by the install seed.

Revision ID: pb1_policy_bundle_versions
Revises: sap1_contract_self_approval
Create Date: 2026-11-27
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "pb1_policy_bundle_versions"
down_revision: Union[str, None] = "sap1_contract_self_approval"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code.
_ACTIONS = ("apply", "rollback")
_SOURCES = ("api", "ci_cd", "admin_ui", "cli")


def _in(column: str, values) -> str:
    return f"{column} IN (" + ", ".join(f"'{v}'" for v in values) + ")"


def upgrade() -> None:
    op.drop_table("policy_bundle_events")
    op.drop_table("policy_bundles")
    op.execute('DROP TYPE IF EXISTS "policybundlestatus"')
    op.execute('DROP TYPE IF EXISTS "policyeventtype"')

    op.create_table(
        "policy_bundles",
        sa.Column("id", sa.String(length=255), nullable=False, comment="pb-<ULID>"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this bundle belongs to"),
        sa.Column("name", sa.String(length=63), nullable=False,
                  comment="The bundle's name, unique in its tenant; also the name of the configuration stack it "
                          "applies as"),
        sa.Column("description", sa.Text(), nullable=True, comment="What the bundle governs"),
        sa.Column("labels", sa.JSON(), nullable=True, comment="Labels of the bundle (not of its documents)"),
        sa.Column("scope_group_id", sa.String(length=255), nullable=True,
                  comment="The resource group whose subtree the documents may govern; null: the whole tenant"),
        sa.Column("active_version", sa.Integer(), nullable=True,
                  comment="The version in force; null before the first apply"),
        sa.Column("latest_version", sa.Integer(), nullable=False, comment="The highest version written"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=True, comment="Who applied the first version"),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["scope_group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_policy_bundles_tenant_name"),
        sa.CheckConstraint("latest_version >= 0", name="ck_policy_bundles_latest_version"),
        sa.CheckConstraint(
            "active_version IS NULL OR (active_version >= 1 AND active_version <= latest_version)",
            name="ck_policy_bundles_active_version",
        ),
        comment="Policy bundles: named, scoped sets of ai.brutor/config/v1 documents",
    )
    op.create_index("ix_policy_bundles_tenant_scope", "policy_bundles", ["tenant_id", "scope_group_id"], unique=False)

    op.create_table(
        "policy_bundle_versions",
        sa.Column("id", sa.String(length=255), nullable=False, comment="pbv-<ULID>"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("bundle_id", sa.String(length=255), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, comment="1, 2, ... per bundle"),
        sa.Column("documents", sa.JSON(), nullable=False,
                  comment="The ai.brutor/config/v1 documents, as applied (no secret values)"),
        sa.Column("documents_digest", sa.String(length=80), nullable=False,
                  comment="sha256: of the JCS of the documents, in the order applied"),
        sa.Column("plan_digest", sa.String(length=80), nullable=False,
                  comment="The digest of the plan the engine applied"),
        sa.Column("action", sa.String(length=16), nullable=False,
                  comment="apply, or rollback (an earlier version's documents)"),
        sa.Column("rollback_of", sa.Integer(), nullable=True,
                  comment="For a rollback: the version whose documents it applied"),
        sa.Column("summary", sa.JSON(), nullable=False, comment="What the apply did: counts by action"),
        sa.Column("message", sa.Text(), nullable=True, comment="Why: the change's note (a commit subject, a ticket)"),
        sa.Column("source", sa.String(length=16), nullable=False, comment="api, ci_cd, admin_ui or cli"),
        sa.Column("source_ref", sa.String(length=500), nullable=True,
                  comment="A git commit, a pipeline run: where the documents came from"),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("applied_by", sa.String(length=255), nullable=False),
        sa.Column("channel", sa.String(length=32), nullable=True,
                  comment="The channel of the request (console, cli, api)"),
        sa.ForeignKeyConstraint(["bundle_id"], ["policy_bundles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("bundle_id", "version", name="uq_policy_bundle_versions_version"),
        sa.CheckConstraint("version >= 1", name="ck_policy_bundle_versions_version"),
        sa.CheckConstraint(_in("action", _ACTIONS), name="ck_policy_bundle_versions_action"),
        sa.CheckConstraint("(action = 'rollback') = (rollback_of IS NOT NULL)",
                           name="ck_policy_bundle_versions_rollback_of"),
        sa.CheckConstraint(_in("source", _SOURCES), name="ck_policy_bundle_versions_source"),
        comment="The versions of the policy bundles, immutable",
    )
    op.create_index("ix_policy_bundle_versions_tenant", "policy_bundle_versions", ["tenant_id"], unique=False)

    # The product's templates are seeded again, in the new form.
    op.execute("DELETE FROM policy_templates")
    op.drop_column("policy_templates", "yaml_content")
    op.add_column("policy_templates", sa.Column(
        "documents", sa.JSON(), nullable=False, comment="The ai.brutor/config/v1 documents of the template"))
    op.alter_column("policy_templates", "name",
                    comment="Template name (unique within its tenant, or among the system's)",
                    existing_type=sa.String(length=255), existing_nullable=False)
    op.alter_column("policy_templates", "tags", comment="Searchable tags",
                    existing_type=sa.JSON(), existing_nullable=True)
    op.alter_column("policy_templates", "is_system", comment="Offered to every tenant",
                    existing_type=sa.Boolean(), existing_nullable=False)
    op.alter_column("policy_templates", "tenant_id", comment="Null for system templates",
                    existing_type=sa.String(length=255), existing_nullable=True)
    op.alter_column("policy_templates", "id", comment="pt-<ULID>",
                    existing_type=sa.String(length=255), existing_nullable=False)
    op.alter_column("policy_templates", "description", comment=None,
                    existing_type=sa.Text(), existing_nullable=True)
    op.alter_column("policy_templates", "category", comment="compliance, security, cost, development",
                    existing_type=sa.String(length=100), existing_nullable=False)
    op.create_table_comment("policy_templates", "Templates of policy bundles")


def downgrade() -> None:
    # The form before this revision, empty (no data is migrated either way).
    op.execute("DELETE FROM policy_templates")
    op.drop_column("policy_templates", "documents")
    op.add_column("policy_templates", sa.Column(
        "yaml_content", sa.Text(), nullable=False, comment="The full YAML policy template"))
    op.alter_column("policy_templates", "name", comment="Template name (unique within scope)",
                    existing_type=sa.String(length=255), existing_nullable=False)
    op.alter_column("policy_templates", "tags", comment="Searchable tags for template discovery",
                    existing_type=sa.JSON(), existing_nullable=True)
    op.alter_column("policy_templates", "is_system",
                    comment="True = system-provided (available to all tenants), False = tenant-scoped",
                    existing_type=sa.Boolean(), existing_nullable=False)
    op.alter_column("policy_templates", "tenant_id",
                    comment="Null for system templates, set for tenant-scoped custom templates",
                    existing_type=sa.String(length=255), existing_nullable=True)
    op.alter_column("policy_templates", "id", comment="ULID format: pt-01J...",
                    existing_type=sa.String(length=255), existing_nullable=False)
    op.alter_column("policy_templates", "description", comment="Template description",
                    existing_type=sa.Text(), existing_nullable=True)
    op.alter_column("policy_templates", "category",
                    comment="Template category: compliance, security, cost, development",
                    existing_type=sa.String(length=100), existing_nullable=False)
    op.create_table_comment("policy_templates", "Pre-built and custom policy templates")

    op.drop_index("ix_policy_bundle_versions_tenant", table_name="policy_bundle_versions")
    op.drop_table("policy_bundle_versions")
    op.drop_index("ix_policy_bundles_tenant_scope", table_name="policy_bundles")
    op.drop_table("policy_bundles")

    op.create_table(
        "policy_bundles",
        sa.Column("id", sa.String(length=255), nullable=False, comment="ULID format: pb-01J..."),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this bundle belongs to"),
        sa.Column("scope_group_id", sa.String(length=255), nullable=False,
                  comment="Resource group this bundle is scoped to"),
        sa.Column("scope_group_path", sa.String(length=1000), nullable=True,
                  comment="Denormalized hierarchy_path snapshot at apply time (e.g. 'Engineering/Frontend')"),
        sa.Column("name", sa.String(length=255), nullable=False, comment="Bundle name from YAML metadata.name"),
        sa.Column("description", sa.Text(), nullable=True, comment="Bundle description from YAML metadata.description"),
        sa.Column("version", sa.String(length=50), nullable=False, comment="Semantic version from YAML metadata.version"),
        sa.Column("labels", sa.JSON(), nullable=True,
                  comment="Arbitrary labels from YAML metadata.labels (e.g. environment, compliance)"),
        sa.Column("yaml_content", sa.Text(), nullable=False, comment="The full canonical YAML policy document"),
        sa.Column("resolved_config", sa.JSON(), nullable=True, comment="Parsed YAML as JSON with resolved references"),
        sa.Column("status", sa.Enum("DRAFT", "VALIDATED", "ACTIVE", "SUPERSEDED", "ROLLED_BACK",
                                    name="policybundlestatus"), nullable=False,
                  comment="Bundle lifecycle: draft → validated → active → superseded | rolled_back"),
        sa.Column("is_active", sa.Boolean(), nullable=False,
                  comment="Whether this is the currently active bundle at its scope"),
        sa.Column("diff_summary", sa.JSON(), nullable=True,
                  comment="Structured diff from previous active bundle at this scope"),
        sa.Column("source", sa.String(length=50), nullable=True,
                  comment="How this bundle was created: api, ci_cd, admin_ui, import"),
        sa.Column("source_ref", sa.String(length=500), nullable=True,
                  comment="External reference: git commit SHA, CI pipeline URL, etc."),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When this bundle was applied (status → ACTIVE)"),
        sa.Column("applied_by", sa.String(length=255), nullable=True, comment="Admin who applied this bundle"),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When this bundle was rolled back"),
        sa.Column("rolled_back_by", sa.String(length=255), nullable=True, comment="Admin who rolled back this bundle"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=True, comment="Admin who created this bundle"),
        sa.ForeignKeyConstraint(["scope_group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Scope-aware policy bundles with versioning and lifecycle tracking",
    )
    op.create_index("ix_policy_bundles_tenant", "policy_bundles", ["tenant_id"], unique=False)
    op.create_index("ix_policy_bundles_tenant_created", "policy_bundles", ["tenant_id", "created_at"], unique=False)
    op.create_index("ix_policy_bundles_tenant_name", "policy_bundles", ["tenant_id", "name"], unique=False)
    op.create_index("ix_policy_bundles_tenant_scope", "policy_bundles", ["tenant_id", "scope_group_id"], unique=False)
    op.create_index("ix_policy_bundles_tenant_scope_active", "policy_bundles",
                    ["tenant_id", "scope_group_id", "is_active"], unique=False)
    op.create_index("ix_policy_bundles_tenant_status", "policy_bundles", ["tenant_id", "status"], unique=False)
    op.create_index("uq_policy_bundles_active_per_scope", "policy_bundles", ["tenant_id", "scope_group_id"],
                    unique=True, postgresql_where=sa.text("is_active = true"))
    op.create_table(
        "policy_bundle_events",
        sa.Column("id", sa.String(length=255), nullable=False, comment="ULID format: pbe-01J..."),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant this event belongs to"),
        sa.Column("bundle_id", sa.String(length=255), nullable=True,
                  comment="The bundle this event relates to (null for dry-run events)"),
        sa.Column("scope_group_id", sa.String(length=255), nullable=False,
                  comment="Denormalized scope from bundle for fast filtering"),
        sa.Column("event_type", sa.Enum("VALIDATED", "APPLIED", "ROLLED_BACK", "DRY_RUN", "SUPERSEDED",
                                        name="policyeventtype"), nullable=False,
                  comment="Event type: validated, applied, rolled_back, dry_run, superseded"),
        sa.Column("diff", sa.JSON(), nullable=True, comment="Structured diff showing what changed"),
        sa.Column("dry_run_result", sa.JSON(), nullable=True, comment="For dry_run events: the full simulation result"),
        sa.Column("admin_id", sa.String(length=255), nullable=False, comment="Admin who triggered this event"),
        sa.Column("admin_type", sa.String(length=20), nullable=False, comment="system_admin or tenant_admin"),
        sa.Column("ip_address", sa.String(length=50), nullable=True, comment="Client IP address"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["bundle_id"], ["policy_bundles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Audit trail for policy bundle operations",
    )
    op.create_index("ix_policy_events_bundle", "policy_bundle_events", ["bundle_id"], unique=False)
    op.create_index("ix_policy_events_tenant", "policy_bundle_events", ["tenant_id"], unique=False)
    op.create_index("ix_policy_events_tenant_created", "policy_bundle_events", ["tenant_id", "created_at"], unique=False)
    op.create_index("ix_policy_events_tenant_scope", "policy_bundle_events", ["tenant_id", "scope_group_id"],
                    unique=False)
