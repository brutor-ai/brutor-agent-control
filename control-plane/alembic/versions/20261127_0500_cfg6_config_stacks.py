# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Configuration as code: `config_stacks`, the stored `Stack` kind.

* `config_stacks`: what each stack's `Stack` document states of it
  (`app/database/models/config_stack.py`): its description, labels,
  default prune and generator (`ai.brutor/generated-by`). One row per
  stack of a tenant; the name is a DNS label. The client-only
  `spec.include` is never stored.

No data is migrated: an installation starts from scratch.

Revision ID: cfg6_config_stacks
Revises: cfg5_group_bindings
Create Date: 2026-11-27
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "cfg6_config_stacks"
down_revision: Union[str, None] = "cfg5_group_bindings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code.
STACK_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"


def upgrade() -> None:
    op.create_table(
        "config_stacks",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(63), nullable=False, comment="The stack's name (a DNS label)"),
        sa.Column("description", sa.Text(), nullable=True, comment="The Stack document's metadata.description"),
        sa.Column("labels", postgresql.JSONB(none_as_null=True), nullable=True,
                  comment="The document's labels (not the reserved ones)"),
        sa.Column("prune", sa.Boolean(), nullable=False, server_default=sa.false(),
                  comment="Whether an apply prunes by default (when the apply does not say)"),
        sa.Column("generated_by", sa.String(128), nullable=True,
                  comment="The ai.brutor/generated-by label: the tool that keeps the stack (a generated stack)"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "name", name="uq_config_stacks_tenant_name"),
        sa.CheckConstraint("length(name) BETWEEN 1 AND 63", name="ck_config_stacks_name_length"),
        sa.CheckConstraint("description IS NULL OR length(description) <= 1024",
                           name="ck_config_stacks_description_length"),
        sa.CheckConstraint(f"name ~ '{STACK_PATTERN}'", name="ck_config_stacks_name"),
        comment="The stacks of configuration as code, as their Stack documents state them",
    )


def downgrade() -> None:
    op.drop_table("config_stacks")
