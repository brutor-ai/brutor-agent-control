# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime hooks: ACS policy attachments of an AI System.

`acs_policy_attachments` holds the customer Agent Control Specification
manifests attached to an AI System, in evaluation order: each one merged and
in the engine's canonical JSON form, with its Rego modules and data, the
entities and schema of its Cedar policies, where it is evaluated (`scope`)
and the Brutor guardrail config serving each of its annotators
(`annotator_bindings`, indexed so a guardrail config's attachments are found
without a scan), and what the operator acknowledged it refuses on gateway
traffic (`gateway_acknowledgement`), so a refusal that appears later, when
the AI System gains a tool, is told apart from one that was accepted.

An Enterprise-only table (the runtime hooks feature). No data is migrated.

Revision ID: pde_03_acs_attachments
Revises: pde_02_hook_coverage
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "pde_03_acs_attachments"
down_revision: Union[str, None] = "pde_02_hook_coverage"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CK_MODE = "mode IN ('enforce','evaluate_only')"
CK_SCOPE = "scope IN ('all','hooks','gateway')"
CK_SPEC = "spec_version IN ('0.4.0-alpha.1','0.5.0-alpha.1')"
CK_SHA = "manifest_sha256 ~ '^[0-9a-f]{64}$'"
CK_JSON = (
    "jsonb_typeof(manifest) = 'object' "
    "AND (rego_bundles IS NULL OR jsonb_typeof(rego_bundles) = 'object') "
    "AND (cedar_documents IS NULL OR jsonb_typeof(cedar_documents) = 'object') "
    "AND jsonb_typeof(bound_points) = 'array' "
    "AND jsonb_typeof(annotator_bindings) = 'object'"
)
CK_COUNTS = "position >= 0 AND version >= 1"
CK_ACKNOWLEDGEMENT = "gateway_acknowledgement IS NULL OR jsonb_typeof(gateway_acknowledgement) = 'object'"

_JSONB = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    op.create_table(
        "acs_policy_attachments",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Attachment id (ULID)"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Owning tenant"),
        sa.Column(
            "group_id",
            sa.String(length=255),
            nullable=False,
            comment="The AI System (resource group) the manifest is attached to",
        ),
        sa.Column("name", sa.String(length=128), nullable=False, comment="The operator's name for the attachment"),
        sa.Column("position", sa.Integer(), nullable=False, comment="Evaluation order within the AI System, from 0"),
        sa.Column(
            "mode",
            sa.String(length=16),
            server_default="enforce",
            nullable=False,
            comment="enforce (its verdict decides) or evaluate_only (its verdict is recorded)",
        ),
        sa.Column(
            "scope",
            sa.String(length=16),
            server_default="all",
            nullable=False,
            comment="Where it is evaluated: all (hooked actions and gateway traffic), hooks, gateway",
        ),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False, comment="Evaluated when true"),
        sa.Column("spec_version", sa.String(length=32), nullable=False, comment="The manifest's specification version"),
        sa.Column(
            "engine_version", sa.String(length=32), nullable=False, comment="The ACS engine version that validated it"
        ),
        sa.Column("manifest", _JSONB, nullable=False, comment="The merged manifest in the engine's canonical JSON form"),
        sa.Column(
            "rego_bundles",
            _JSONB,
            nullable=True,
            comment="Per Rego policy: its modules ({file name: source}) and data documents ([{mount, document}])",
        ),
        sa.Column(
            "cedar_documents",
            _JSONB,
            nullable=True,
            comment="Per Cedar policy: the entities (array) and schema (object) its entities_path and schema_path name",
        ),
        sa.Column(
            "manifest_sha256",
            sa.String(length=64),
            nullable=False,
            comment="SHA-256 (hex) of the canonical JSON of the manifest, the Rego bundles and the Cedar documents",
        ),
        sa.Column("bound_points", _JSONB, nullable=False, comment="The intervention points the manifest binds"),
        sa.Column(
            "annotator_bindings",
            _JSONB,
            server_default=sa.text("'{}'"),
            nullable=False,
            comment="Per annotator the manifest declares: the guardrail config serving it, a detector subset, its input",
        ),
        sa.Column(
            "gateway_acknowledgement",
            _JSONB,
            nullable=True,
            comment="What the operator acknowledged the attachment refuses on gateway traffic: refused tools, held streams, by, at",
        ),
        sa.Column(
            "version",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
            comment="Raised by one on every change of content, mode or scope",
        ),
        sa.Column(
            "created_by",
            sa.String(length=255),
            nullable=True,
            comment=(
                "Admin who created this resource. System-set on insert from "
                "the acting request; never accepted from a request body."
            ),
        ),
        sa.Column(
            "updated_by",
            sa.String(length=255),
            nullable=True,
            comment=(
                "Admin who last modified this resource. System-set on update; "
                "never accepted from a request body."
            ),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "group_id", "name", name="uq_acs_policy_attachments_name"),
        sa.UniqueConstraint(
            "tenant_id", "group_id", "position", name="uq_acs_policy_attachments_position",
            deferrable=True, initially="DEFERRED",
        ),
        sa.CheckConstraint(CK_MODE, name="ck_acs_policy_attachments_mode"),
        sa.CheckConstraint(CK_SCOPE, name="ck_acs_policy_attachments_scope"),
        sa.CheckConstraint(CK_SPEC, name="ck_acs_policy_attachments_spec"),
        sa.CheckConstraint(CK_SHA, name="ck_acs_policy_attachments_sha"),
        sa.CheckConstraint(CK_JSON, name="ck_acs_policy_attachments_json"),
        sa.CheckConstraint(CK_COUNTS, name="ck_acs_policy_attachments_counts"),
        sa.CheckConstraint(CK_ACKNOWLEDGEMENT, name="ck_acs_policy_attachments_acknowledgement"),
        comment="ACS policy attachments: customer Agent Control Specification manifests attached to AI Systems",
    )
    op.create_index(
        "ix_acs_policy_attachments_bindings",
        "acs_policy_attachments",
        ["annotator_bindings"],
        postgresql_using="gin",
        postgresql_ops={"annotator_bindings": "jsonb_path_ops"},
    )
    op.create_index(
        "ix_acs_policy_attachments_group",
        "acs_policy_attachments",
        ["tenant_id", "group_id", "enabled", "position"],
    )


def downgrade() -> None:
    op.drop_index("ix_acs_policy_attachments_group", table_name="acs_policy_attachments")
    op.drop_index("ix_acs_policy_attachments_bindings", table_name="acs_policy_attachments")
    op.drop_table("acs_policy_attachments")
