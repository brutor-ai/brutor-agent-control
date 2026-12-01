# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime log levels get their own table; Traffic Data Import keeps the
trail of a vendor's revisions.

* `runtime_log_levels`: one row per logger name an administrator set a
  level for, for every replica: the level, who set it and when. The level no
  longer rides in `scheduler_runtime_state` (no data is migrated).
* `usage_import_supersessions`: a vendor's revision of usage already
  imported. The ledger row is updated in place; this row keeps its figures
  before and after and the runs on both sides.
* `usage_import_run_logs.rows_superseded`: how many rows a run revised.
* `usage_log_dead_letters`: a usage record the database kept refusing, set
  aside by the Core Gateway after its last retry, as it was, and what an
  administrator did with it (re-inserted, found already in the ledger, or
  the last re-insert the database refused).

Revision ID: fxb_ops_log_levels_revisions
Revises: fxb_imports_live_connectors
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "fxb_ops_log_levels_revisions"
down_revision: Union[str, None] = "fxb_imports_live_connectors"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "runtime_log_levels",
        sa.Column("module", sa.String(length=255), nullable=False, comment="Python logger name the level applies to."),
        sa.Column("level", sa.String(length=16), nullable=False, comment="trace, debug, info, warn or error."),
        sa.Column(
            "set_by", sa.String(length=255), nullable=True,
            comment="Id of the administrator who set it; NULL when no administrator is known.",
        ),
        sa.Column(
            "set_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
            comment="When it was set.",
        ),
        sa.CheckConstraint(
            "level IN ('trace', 'debug', 'info', 'warn', 'error')", name="ck_runtime_log_levels_level"
        ),
        sa.PrimaryKeyConstraint("module"),
    )

    op.create_table(
        "usage_import_supersessions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False),
        sa.Column("connector_id", sa.String(length=64), nullable=True),
        sa.Column("run_id", sa.String(length=64), nullable=False,
                  comment="The run that read the revised figures."),
        sa.Column("superseded_run_id", sa.String(length=64), nullable=True,
                  comment="The run that had written the figures replaced."),
        sa.Column("request_id", sa.String(length=255), nullable=False,
                  comment="The ledger row's request_id (period and identity)."),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("before", sa.JSON(), nullable=False,
                  comment="input_tokens, output_tokens, total_tokens, cost_usd, currency before."),
        sa.Column("after", sa.JSON(), nullable=False, comment="The same after."),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connector_id"], ["usage_import_connectors.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_usage_import_supersessions_connector", "usage_import_supersessions",
        ["tenant_id", "connector_id", "created_at"],
    )
    op.create_index("ix_usage_import_supersessions_request", "usage_import_supersessions", ["request_id"])
    op.add_column(
        "usage_import_run_logs",
        sa.Column("rows_superseded", sa.Integer(), nullable=False, server_default="0"),
    )

    op.create_table(
        "usage_log_dead_letters",
        sa.Column("id", sa.String(length=64), nullable=False,
                  comment="'udl-' and a digest of the record: one record per usage row."),
        sa.Column("tenant_id", sa.String(length=255), nullable=True,
                  comment="The record's tenant; NULL when the record no longer decodes far enough to say."),
        sa.Column("request_id", sa.String(length=255), nullable=True,
                  comment="The record's request_id, when it has one."),
        sa.Column("usage_row", postgresql.JSONB(astext_type=sa.Text()), nullable=False,
                  comment="The usage record as the gateway spooled it (a JSON string when it no longer decoded)."),
        sa.Column("error", sa.Text(), nullable=False, comment="The database's last refusal."),
        sa.Column("attempts", sa.Integer(), nullable=False, comment="Inserts the database refused."),
        sa.Column("first_failed_at", sa.DateTime(timezone=True), nullable=False, comment="The first refusal."),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False,
                  comment="When it was set aside here."),
        sa.Column("resolution", sa.String(length=32), nullable=True,
                  comment="'reinserted' or 'already_in_ledger'; NULL while the record is open."),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True, comment="When it was resolved."),
        sa.Column("resolved_by", sa.String(length=255), nullable=True,
                  comment="The administrator who resolved it."),
        sa.Column("resolved_row", postgresql.JSONB(astext_type=sa.Text()), nullable=True,
                  comment="The usage record as re-inserted, corrections applied."),
        sa.Column("last_reinsert_error", sa.Text(), nullable=True,
                  comment="The database's refusal of the last re-insert, while the record is open."),
        sa.Column("last_reinsert_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When a re-insert was last tried."),
        sa.CheckConstraint(
            "resolution IS NULL OR resolution IN ('reinserted', 'already_in_ledger')",
            name="ck_usage_log_dead_letters_resolution",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_usage_log_dead_letters_tenant", "usage_log_dead_letters", ["tenant_id", "recorded_at"])


def downgrade() -> None:
    op.drop_index("ix_usage_log_dead_letters_tenant", table_name="usage_log_dead_letters")
    op.drop_table("usage_log_dead_letters")
    op.drop_column("usage_import_run_logs", "rows_superseded")
    op.drop_index("ix_usage_import_supersessions_request", table_name="usage_import_supersessions")
    op.drop_index("ix_usage_import_supersessions_connector", table_name="usage_import_supersessions")
    op.drop_table("usage_import_supersessions")
    op.drop_table("runtime_log_levels")
