# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Configuration as code: `config_ownership`, and the natural key of
semantic policies.

* `config_ownership`: which stack owns each resource an apply of the
  Declarative Configuration API wrote (`app/database/models/config_ownership.py`).
  One row per resource (tenant, kind, resource id); the stack's name is a
  DNS label; the channel is one of the audit trail's five.
* `uq_semantic_policies_tenant_name`: a semantic policy's name names one
  policy of its tenant. The admin API refused a duplicate name in code
  only; configuration as code looks policies up by name, so the database
  holds it too.

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
a tenant whose semantic policies had distinct names, so it is changed in
place rather than followed by another: no installation can have applied it
to rows it would now treat differently. A name two semantic policies shared
is made unique (upgrade_backfill).

Revision ID: cfg1_config_ownership
Revises: aud1_audit_attribution
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.database.upgrade_backfill import rename_duplicates

revision: str = "cfg1_config_ownership"
down_revision: Union[str, None] = "aud1_audit_attribution"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code.
CHANNELS = ("api_token", "cli", "console", "service_account", "system")
STACK_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"


def upgrade() -> None:
    allowed = ", ".join(f"'{c}'" for c in sorted(CHANNELS))
    op.create_table(
        "config_ownership",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(64), nullable=False, comment="The document kind (Guardrail, ArgumentPolicy, ...)"),
        sa.Column("resource_id", sa.String(255), nullable=False, comment="The resource's own id in its kind's table"),
        sa.Column("name", sa.String(255), nullable=False,
                  comment="The resource's name (natural key) when it was last applied"),
        sa.Column("stack", sa.String(63), nullable=False, comment="The stack that owns the resource"),
        sa.Column("applied_digest", sa.String(71), nullable=False,
                  comment="Digest of the normalized document after the last apply"),
        sa.Column("plan_digest", sa.String(71), nullable=False,
                  comment="Digest of the plan the last apply carried out"),
        sa.Column("fingerprint_kid", sa.String(16), nullable=True,
                  comment="Key version of the secret fingerprints in applied_digest"),
        sa.Column("labels", postgresql.JSONB(none_as_null=True), nullable=True,
                  comment="The document's labels (not the reserved ones)"),
        sa.Column("generated_by", sa.String(128), nullable=True,
                  comment="The ai.brutor/generated-by label: the tool that generated the document"),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("applied_by", sa.String(255), nullable=False, comment="The administrator who applied it"),
        sa.Column("channel", sa.String(20), nullable=False, comment="The channel the apply came through"),
        sa.UniqueConstraint("tenant_id", "kind", "resource_id", name="uq_config_ownership_resource"),
        sa.CheckConstraint(f"channel IN ({allowed})", name="ck_config_ownership_channel"),
        sa.CheckConstraint("length(stack) BETWEEN 1 AND 63", name="ck_config_ownership_stack_length"),
        sa.CheckConstraint(f"stack ~ '{STACK_PATTERN}'", name="ck_config_ownership_stack"),
        comment="Which stack of configuration as code owns each resource it applied",
    )
    op.create_index("ix_config_ownership_tenant_stack", "config_ownership", ["tenant_id", "stack"])
    # A name an earlier release let two policies share (upgrade_backfill).
    rename_duplicates(op.get_bind(), "semantic_policies", ["tenant_id"])
    op.create_unique_constraint("uq_semantic_policies_tenant_name", "semantic_policies", ["tenant_id", "name"])


def downgrade() -> None:
    op.drop_constraint("uq_semantic_policies_tenant_name", "semantic_policies", type_="unique")
    op.drop_index("ix_config_ownership_tenant_stack", table_name="config_ownership")
    op.drop_table("config_ownership")
