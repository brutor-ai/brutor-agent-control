# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Administrators reset a Portal end user's second factor under dual control.

* `end_user_mfa_resets`: one row per request to remove an end user's second
  factor, and its outcome (pending, completed, cancelled, expired), with the
  requester, the approver and the reason. At most one pending request per
  end user. A row outlives its user (`end_user_id` is set to null) and goes
  with its tenant.

Revision ID: fxb_webc_portal_mfa_resets
Revises: fxb_webb_portal_recovery
Create Date: 2026-11-23
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "fxb_webc_portal_mfa_resets"
down_revision: Union[str, None] = "fxb_webb_portal_recovery"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "end_user_mfa_resets"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="The end user's tenant"),
        sa.Column(
            "end_user_id", sa.Integer(), nullable=True,
            comment="The end user (null once the user is deleted; the record stays)",
        ),
        sa.Column(
            "target_username", sa.String(length=255), nullable=False,
            comment="The end user's name when the reset was requested",
        ),
        sa.Column("reason", sa.Text(), nullable=False, comment="Why: what the requester was told and checked"),
        sa.Column("status", sa.String(length=16), nullable=False, comment="pending | completed | cancelled | expired"),
        sa.Column(
            "requested_by_principal", sa.String(length=32), nullable=False,
            comment="tenant | system: the requester's principal",
        ),
        sa.Column("requested_by_id", sa.String(length=50), nullable=False),
        sa.Column("requested_by_name", sa.String(length=255), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column(
            "expires_at", sa.DateTime(timezone=True), nullable=False, comment="A pending request ends unapproved then"
        ),
        sa.Column("approved_by_principal", sa.String(length=32), nullable=True),
        sa.Column("approved_by_id", sa.String(length=50), nullable=True),
        sa.Column("approved_by_name", sa.String(length=255), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_by_name", sa.String(length=255), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending','completed','cancelled','expired')", name="ck_end_user_mfa_resets_status"
        ),
        sa.CheckConstraint(
            "(status = 'completed') = (completed_at IS NOT NULL)", name="ck_end_user_mfa_resets_completed"
        ),
        sa.CheckConstraint(
            "(status = 'cancelled') = (cancelled_at IS NOT NULL)", name="ck_end_user_mfa_resets_cancelled"
        ),
        sa.CheckConstraint("length(btrim(reason)) >= 10", name="ck_end_user_mfa_resets_reason"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["end_user_id"], ["end_users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        comment="Second-factor resets of Portal end users: requests, approvals, outcomes",
    )
    op.create_index(
        "uix_end_user_mfa_resets_pending", _TABLE, ["end_user_id"], unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index("ix_end_user_mfa_resets_tenant", _TABLE, ["tenant_id", "requested_at"])


def downgrade() -> None:
    op.drop_index("ix_end_user_mfa_resets_tenant", table_name=_TABLE)
    op.drop_index("uix_end_user_mfa_resets_pending", table_name=_TABLE)
    op.drop_table(_TABLE)
