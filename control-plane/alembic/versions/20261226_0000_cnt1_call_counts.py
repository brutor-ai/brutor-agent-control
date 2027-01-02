# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a customer's plan counts of its calls (Enterprise).

* `proxy_logs.plan_count`, `proxy_logs.plan_counted_at`: the mark of a call
  that was counted for the tenant's plan, and when it was. Outside the sealed
  content, and NULL on every row where nobody counts.
* `tenant_call_counts`: the gateway's counters as they were last written down.

Only additions: a table, and two columns that may be NULL with no default. The
release before this one runs on the changed schema. The index has the marked
rows only, so it is empty when it is made; making it reads `proxy_logs` once.

Revision ID: cnt1_call_counts
Revises: shr1_outbound_hosts
Create Date: 2026-12-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "cnt1_call_counts"
down_revision: Union[str, None] = "shr1_outbound_hosts"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("proxy_logs", sa.Column(
        "plan_count", sa.Integer(), nullable=True,
        comment="How many governed calls of the tenant's plan this row stands for: 1, or the requests of a "
                "batch job. Below zero: test calls. NULL: not counted",
    ))
    op.add_column("proxy_logs", sa.Column(
        "plan_counted_at", _WHEN, nullable=True,
        comment="When they were counted, which says the day and the month they belong to",
    ))
    op.create_index(
        "ix_proxy_logs_plan_counted", "proxy_logs", ["tenant_id", "plan_counted_at"],
        postgresql_where=sa.text("plan_count IS NOT NULL"), postgresql_include=["plan_count"],
    )
    op.create_table(
        "tenant_call_counts",
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("kind", sa.String(20), primary_key=True, comment="governed, test (also in governed) or refused"),
        sa.Column("period_start", sa.Date(), primary_key=True,
                  comment="In UTC: the first day of the month; of refused calls, the day"),
        sa.Column("calls", sa.BigInteger(), nullable=False),
        sa.Column("counted_at", _WHEN, nullable=False, comment="The calls counted until then are in it"),
        sa.CheckConstraint("kind IN ('governed', 'test', 'refused')", name="ck_tenant_call_counts_kind"),
        sa.CheckConstraint("calls >= 0", name="ck_tenant_call_counts_calls"),
        comment="The gateway's counters of what a tenant's plan limits, written down every minute; empty elsewhere",
    )


def downgrade() -> None:
    op.drop_table("tenant_call_counts")
    op.drop_index("ix_proxy_logs_plan_counted", table_name="proxy_logs")
    op.drop_column("proxy_logs", "plan_counted_at")
    op.drop_column("proxy_logs", "plan_count")
