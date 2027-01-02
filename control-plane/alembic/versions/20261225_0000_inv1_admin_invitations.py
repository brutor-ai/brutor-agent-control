# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Who is invited to administer a tenant that is provisioned from outside.

`admin_invitations`: see `app/database/models/cloud.py`. One new table, empty
until somebody is invited, so the release before runs on the changed schema.

Revision ID: inv1_admin_invitations
Revises: del1_cloud_job_work
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "inv1_admin_invitations"
down_revision: Union[str, None] = "del1_cloud_job_work"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_WHEN = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "admin_invitations",
        sa.Column("id", sa.String(40), primary_key=True, comment="inv- and a ULID"),
        sa.Column("customer_id", sa.String(40), nullable=False),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False, comment="first, or recovery"),
        sa.Column("job_id", sa.String(40), nullable=True, unique=True, comment="Of a recovery: its job"),
        sa.Column("email", sa.String(254), nullable=False, comment="The person invited"),
        sa.Column("secret_sha256", sa.String(64), nullable=True, unique=True,
                  comment="Of the tenant and the secret in the link. The secret is made when the mail is, and is kept nowhere"),
        sa.Column("created_at", _WHEN, nullable=False),
        sa.Column("approved_at", _WHEN, nullable=True, comment="Of a recovery"),
        sa.Column("approved_by", sa.String(50), nullable=True, comment="Of a recovery: the system administrator"),
        sa.Column("due_at", _WHEN, nullable=True,
                  comment="When the link may go out. NULL: not before somebody approves"),
        sa.Column("expires_at", _WHEN, nullable=True, comment="NULL until the link of a recovery goes out"),
        sa.Column("sent_at", _WHEN, nullable=True, comment="When the link went out"),
        sa.Column("ended_at", _WHEN, nullable=True),
        sa.Column("end_reason", sa.String(20), nullable=True),
        sa.Column("accepted_by", sa.String(50), nullable=True, comment="The administrator it made"),
        sa.Column("notices", postgresql.JSONB(), nullable=False,
                  comment="[{kind, admin_id, status, attempts}]: whom to tell what. admin_id null: the person invited"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0", comment="At sending the link"),
        sa.Column("try_at", _WHEN, nullable=True, comment="When something is sent next. NULL: nothing is left"),
        sa.Column("claimed_until", _WHEN, nullable=True, comment="Somebody is sending until then"),
        sa.CheckConstraint("kind IN ('first', 'recovery')", name="ck_admin_invitations_kind"),
        sa.CheckConstraint("(kind = 'recovery') = (job_id IS NOT NULL)", name="ck_admin_invitations_job"),
        sa.CheckConstraint("(ended_at IS NULL) = (end_reason IS NULL)", name="ck_admin_invitations_ended"),
        sa.CheckConstraint(
            "end_reason IS NULL OR end_reason IN ('accepted', 'replaced', 'withdrawn', 'state', 'administrator', "
            "'refused', 'stopped', 'expired')", name="ck_admin_invitations_end_reason"),
        comment="Invitations of administrators of provisioned tenants; empty elsewhere",
    )
    op.create_index("uq_admin_invitations_open", "admin_invitations", ["tenant_id"], unique=True,
                    postgresql_where=sa.text("ended_at IS NULL"))
    op.create_index("ix_admin_invitations_tenant", "admin_invitations", ["tenant_id", "created_at"])
    op.create_index("ix_admin_invitations_try_at", "admin_invitations", ["try_at"])


def downgrade() -> None:
    op.drop_table("admin_invitations")
