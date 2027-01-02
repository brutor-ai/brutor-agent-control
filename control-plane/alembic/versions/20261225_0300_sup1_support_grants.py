# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""When the operator's staff may see a provisioned tenant's data.

`support_grants`: see `app/database/models/cloud.py`. One new table, empty
until a tenant's administrator gives a permission, so the release before runs
on the changed schema.

Revision ID: sup1_support_grants
Revises: lim2_ai_system_swap
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "sup1_support_grants"
down_revision: Union[str, None] = "lim2_ai_system_swap"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "support_grants",
        sa.Column("id", sa.String(40), primary_key=True, comment="sgr- and a ULID"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mode", sa.String(20), nullable=False, comment="read, or read_and_change"),
        sa.Column("area", sa.String(20), nullable=False, comment="all, logs or configuration"),
        sa.Column("note", sa.String(500), nullable=True, comment="What it is for, in the words of who gave it"),
        sa.Column("given_by", sa.String(50), nullable=False, comment="The administrator of the tenant"),
        sa.Column("given_by_name", sa.String(255), nullable=False, comment="Its name then: the account may be gone"),
        sa.Column("starts_at", _WHEN, nullable=False),
        sa.Column("ends_at", _WHEN, nullable=False, comment="1 to 72 hours after the start"),
        sa.Column("ended_at", _WHEN, nullable=True, comment="When it ended. Past `ends_at` it is over without it"),
        sa.Column("ended_by", sa.String(20), nullable=True, comment="time, customer, brutor or state"),
        sa.Column("ended_by_name", sa.String(255), nullable=True, comment="The person, when one ended it"),
        sa.Column("notices", postgresql.JSONB(), nullable=False,
                  comment="[{kind, admin_id, status, attempts}]: whom to tell of the start or the end"),
        sa.Column("try_at", _WHEN, nullable=True, comment="When something is sent next. NULL: nothing is left"),
        sa.Column("claimed_until", _WHEN, nullable=True, comment="Somebody is sending until then"),
        sa.CheckConstraint("mode IN ('read', 'read_and_change')", name="ck_support_grants_mode"),
        sa.CheckConstraint("area IN ('all', 'logs', 'configuration')", name="ck_support_grants_area"),
        sa.CheckConstraint("ends_at > starts_at", name="ck_support_grants_time"),
        sa.CheckConstraint("(ended_at IS NULL) = (ended_by IS NULL)", name="ck_support_grants_ended"),
        sa.CheckConstraint("ended_by IS NULL OR ended_by IN ('time', 'customer', 'brutor', 'state')",
                           name="ck_support_grants_ended_by"),
        comment="When the operator's staff may see a provisioned tenant's data; empty elsewhere",
    )
    op.create_index("ix_support_grants_tenant", "support_grants", ["tenant_id", "starts_at"])
    op.create_index("ix_support_grants_ends_at", "support_grants", ["ends_at"], postgresql_where=sa.text("ended_at IS NULL"))
    op.create_index("ix_support_grants_try_at", "support_grants", ["try_at"])


def downgrade() -> None:
    op.drop_table("support_grants")
