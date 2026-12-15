# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Prompt-cache bindings: one default per group, one override per group and model.

`resource_group_prompt_cache_policies` was keyed by (group, policy), so a
policy could not be a group's default and the override of one of its
models, nor the override of two of its models: the second row was refused
by the key. It is keyed by a surrogate `id` now, with the two rules the
runtime reads by:

* `uq_rgpcp_group_default`: one row with no model per group (its default
  policy);
* `uq_rgpcp_group_model`: one row per group and model (the override).

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
no binding (it dropped the table), so it is changed in place rather than
followed by another: no installation can have applied it to rows it would
now treat differently. The bindings are kept: read before the table is made
again and written into it, the first by policy id where an earlier release
let a group have two defaults or two overrides of one model (the others are
logged).

Revision ID: pc1_prompt_cache_binding_keys
Revises: aid1_approved_builds
Create Date: 2026-11-27
"""

import logging
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "pc1_prompt_cache_binding_keys"
down_revision: Union[str, None] = "aid1_approved_builds"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "resource_group_prompt_cache_policies"


def upgrade() -> None:
    bind = op.get_bind()
    before = bind.execute(sa.text(
        f"SELECT resource_group_id, prompt_cache_policy_id, model_id FROM {TABLE} "
        f"ORDER BY resource_group_id, model_id, prompt_cache_policy_id"
    )).all()
    op.drop_table(TABLE)
    op.create_table(
        TABLE,
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("resource_group_id", sa.String(length=50), nullable=False),
        sa.Column("prompt_cache_policy_id", sa.String(length=50), nullable=False),
        sa.Column("model_id", sa.String(length=50), nullable=True),
        sa.ForeignKeyConstraint(["model_id"], ["llm_model.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["prompt_cache_policy_id"], ["prompt_cache_policies.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["resource_group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Binds prompt-cache policies to resource groups. NULL model_id is the group default; non-NULL is a "
                "per-model override.",
    )
    op.create_index("ix_resource_group_prompt_cache_policies_policy", TABLE, ["prompt_cache_policy_id"], unique=False)
    op.create_index("uq_rgpcp_group_default", TABLE, ["resource_group_id"], unique=True,
                    postgresql_where=sa.text("model_id IS NULL"), sqlite_where=sa.text("model_id IS NULL"))
    op.create_index("uq_rgpcp_group_model", TABLE, ["resource_group_id", "model_id"], unique=True,
                    postgresql_where=sa.text("model_id IS NOT NULL"), sqlite_where=sa.text("model_id IS NOT NULL"))
    _keep_bindings(bind, before)


def _keep_bindings(bind, rows) -> None:
    """The bindings an earlier release made: one default per group and one
    override per group and model, the first by policy id."""
    kept, seen = [], set()
    for group_id, policy_id, model_id in rows:
        if (group_id, model_id) in seen:
            continue
        seen.add((group_id, model_id))
        kept.append({"g": group_id, "p": policy_id, "m": model_id})
    if kept:
        bind.execute(sa.text(
            f"INSERT INTO {TABLE} (resource_group_id, prompt_cache_policy_id, model_id) VALUES (:g, :p, :m)"
        ), kept)
    if len(kept) != len(rows):
        logging.getLogger("alembic.runtime.migration").warning(
            "%s: %d of %d bindings kept; a group had two defaults or two overrides of one model",
            TABLE, len(kept), len(rows))


def downgrade() -> None:
    op.drop_table(TABLE)
    op.create_table(
        TABLE,
        sa.Column("resource_group_id", sa.String(length=50), nullable=False),
        sa.Column("prompt_cache_policy_id", sa.String(length=50), nullable=False),
        sa.Column("model_id", sa.String(length=50), nullable=True),
        sa.ForeignKeyConstraint(["model_id"], ["llm_model.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["prompt_cache_policy_id"], ["prompt_cache_policies.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["resource_group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("resource_group_id", "prompt_cache_policy_id"),
        # The table as the previous revision has it, its comment too.
        comment="Binds prompt-cache policies to resource groups. NULL model_id is the group default; non-NULL is a "
                "per-model override.",
    )
    op.create_index("ix_resource_group_prompt_cache_policies_policy", TABLE, ["prompt_cache_policy_id"], unique=False)
