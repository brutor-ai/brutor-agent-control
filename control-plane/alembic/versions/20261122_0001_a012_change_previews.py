# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A drafted configuration change can be replayed before it is applied.

* `ai_system_change_previews`: a change an administrator has drafted and not
  applied, held as a draft contract. It stores the closure the AI System has
  when the preview is built (`base_closure`, `base_hash`) and the closure it
  would have with the change (`draft_closure`, `draft_hash`), with the
  contract diff between them. It is never a contract version (nothing
  approves, promotes or activates it) and it expires (`expires_at`).
* `ai_system_replay_runs` names either a contract or one side of a preview
  (`preview_id`, `preview_side`), never both (`ck_replay_runs_one_closure`).
  `contract_id` is therefore NULL exactly when the run evaluates a preview,
  and the lifecycle gate, which counts runs by contract, never counts one.

No data is migrated: installs start from scratch.

Revision ID: a012_change_previews
Revises: a011_replay_data_lifecycle
Create Date: 2026-11-22
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a012_change_previews"
down_revision: Union[str, None] = "a011_replay_data_lifecycle"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PREVIEWS = "ai_system_change_previews"
_RUNS = "ai_system_replay_runs"
_CHECK = "ck_replay_runs_one_closure"
_FK = "ai_system_replay_runs_preview_id_fkey"

_CONTRACT_COMMENT = (
    "The contract this run evaluates: every recorded step is re-decided under its "
    "frozen closure, never the live configuration. The lifecycle gate counts only "
    "runs of the contract being promoted. NULL exactly when the run evaluates a preview."
)
_OLD_CONTRACT_COMMENT = (
    "The contract this run evaluates: every recorded step is re-decided under its "
    "frozen closure, never the live configuration. The lifecycle gate counts only "
    "runs of the contract being promoted."
)


def upgrade() -> None:
    op.create_table(
        _PREVIEWS,
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("ai_system_id", sa.String(length=255), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column(
            "changes", postgresql.JSONB(), nullable=False,
            comment="The drafted change: the typed operations, as validated.",
        ),
        sa.Column("base_closure", postgresql.JSONB(), nullable=False),
        sa.Column(
            "base_hash", sa.String(length=80), nullable=False,
            comment=(
                "The live closure's hash when the preview was built. A preview whose "
                "base no longer matches the live configuration is stale: it cannot be "
                "replayed or applied, only rebuilt."
            ),
        ),
        sa.Column("draft_closure", postgresql.JSONB(), nullable=False),
        sa.Column("draft_hash", sa.String(length=80), nullable=False),
        sa.Column(
            "diff_summary", postgresql.JSONB(), nullable=True,
            comment="The contract diff from base to draft: what the change widens and narrows.",
        ),
        sa.Column("created_by", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("applied_by", sa.String(length=255), nullable=True),
        sa.CheckConstraint("expires_at > created_at", name="ck_change_previews_expiry"),
        sa.ForeignKeyConstraint(["ai_system_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment=(
            "A drafted, unapplied configuration change as a draft contract: replayed, "
            "never active, never promotable, never read live."
        ),
    )
    op.create_index("ix_change_previews_expiry", _PREVIEWS, ["expires_at"])
    op.create_index("ix_change_previews_system", _PREVIEWS, ["tenant_id", "ai_system_id", "created_at"])
    op.create_index(op.f("ix_ai_system_change_previews_ai_system_id"), _PREVIEWS, ["ai_system_id"])
    op.create_index(op.f("ix_ai_system_change_previews_tenant_id"), _PREVIEWS, ["tenant_id"])

    op.add_column(
        _RUNS,
        sa.Column(
            "preview_id", sa.String(length=64), nullable=True,
            comment=(
                "The change preview this run evaluates, instead of a contract. Never "
                "counted by the lifecycle gate."
            ),
        ),
    )
    op.add_column(
        _RUNS,
        sa.Column(
            "preview_side", sa.String(length=8), nullable=True,
            comment=(
                "Which closure of the preview: 'base' (the configuration the preview "
                "was built on) or 'draft' (with the change)."
            ),
        ),
    )
    op.alter_column(
        _RUNS, "contract_id", existing_type=sa.String(length=64), nullable=True,
        comment=_CONTRACT_COMMENT, existing_comment=_OLD_CONTRACT_COMMENT,
    )
    op.create_foreign_key(_FK, _RUNS, _PREVIEWS, ["preview_id"], ["id"], ondelete="CASCADE")
    op.create_check_constraint(
        _CHECK,
        _RUNS,
        "(contract_id IS NOT NULL AND preview_id IS NULL AND preview_side IS NULL)"
        " OR (contract_id IS NULL AND preview_id IS NOT NULL"
        " AND preview_side IS NOT NULL AND preview_side IN ('base', 'draft'))",
    )
    op.create_index("ix_replay_runs_preview", _RUNS, ["tenant_id", "preview_id", "started_at"])


def downgrade() -> None:
    op.drop_index("ix_replay_runs_preview", table_name=_RUNS)
    op.drop_constraint(_CHECK, _RUNS, type_="check")
    op.drop_constraint(_FK, _RUNS, type_="foreignkey")
    op.execute("DELETE FROM ai_system_replay_runs WHERE contract_id IS NULL")
    op.alter_column(
        _RUNS, "contract_id", existing_type=sa.String(length=64), nullable=False,
        comment=_OLD_CONTRACT_COMMENT, existing_comment=_CONTRACT_COMMENT,
    )
    op.drop_column(_RUNS, "preview_side")
    op.drop_column(_RUNS, "preview_id")
    op.drop_index(op.f("ix_ai_system_change_previews_tenant_id"), table_name=_PREVIEWS)
    op.drop_index(op.f("ix_ai_system_change_previews_ai_system_id"), table_name=_PREVIEWS)
    op.drop_index("ix_change_previews_system", table_name=_PREVIEWS)
    op.drop_index("ix_change_previews_expiry", table_name=_PREVIEWS)
    op.drop_table(_PREVIEWS)
