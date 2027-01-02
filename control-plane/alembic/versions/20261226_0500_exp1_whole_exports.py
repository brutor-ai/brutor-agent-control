# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The archives of everything that is a tenant's.

`whole_exports`: see `app/database/models/cloud.py`. One new table, empty until
a provisioned tenant asks for its export, so the release before runs on the
changed schema.

Revision ID: exp1_whole_exports
Revises: psk1_admin_passkeys
Create Date: 2026-12-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "exp1_whole_exports"
down_revision: Union[str, None] = "psk1_admin_passkeys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "whole_exports",
        sa.Column("id", sa.String(40), primary_key=True, comment="The id of its job"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("asked_by", sa.String(50), nullable=True,
                  comment="The administrator of the tenant. NULL: asked for from outside"),
        sa.Column("asked_by_name", sa.String(255), nullable=True, comment="Its name then: the account may be gone"),
        sa.Column("progress", JSONB, nullable=True, comment="{part, done, total}: counts only"),
        sa.Column("contents", JSONB, nullable=True, comment="What is in it and what is not: names of ours and counts"),
        sa.Column("archive_bytes", sa.BigInteger, nullable=True),
        sa.Column("archive_sha256", sa.String(64), nullable=True),
        sa.Column("ready_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("available_until", sa.DateTime(timezone=True), nullable=True, comment="7 days after `ready_at`"),
        sa.Column("sealed_key", sa.Text, nullable=True,
                  comment="The key of its pieces, encrypted. NULL: nobody can open them any more"),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True, comment="From when it can be downloaded no more"),
        sa.Column("ended_by", sa.String(20), nullable=True, comment="expired, replaced, customer, failed or stopped"),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True, comment="When the last of its pieces was gone"),
        sa.Column("permits", JSONB, nullable=False, server_default=sa.text("'[]'"),
                  comment="[{admin_id, session, until, last}]: who proved a second factor for a download, in which session"),
        sa.Column("downloads", sa.Integer, nullable=False, server_default=sa.text("0"),
                  comment="How often it was downloaded to its end"),
        sa.Column("notices", JSONB, nullable=False, server_default=sa.text("'[]'"),
                  comment="[{kind, admin_id, status, attempts}]: whom to tell that it was asked for or is ready"),
        sa.Column("try_at", sa.DateTime(timezone=True), nullable=True,
                  comment="When something is sent next. NULL: nothing is left"),
        sa.Column("claimed_until", sa.DateTime(timezone=True), nullable=True, comment="Somebody is sending until then"),
        sa.CheckConstraint("(ended_at IS NULL) = (ended_by IS NULL)", name="ck_whole_exports_ended"),
        sa.CheckConstraint(
            "ended_by IS NULL OR ended_by IN ('expired', 'replaced', 'customer', 'failed', 'stopped')",
            name="ck_whole_exports_ended_by"),
        sa.CheckConstraint("ended_at IS NULL OR sealed_key IS NULL", name="ck_whole_exports_key"),
        sa.CheckConstraint(
            "ready_at IS NULL OR (archive_bytes IS NOT NULL AND archive_sha256 IS NOT NULL AND available_until IS NOT NULL)",
            name="ck_whole_exports_ready"),
        comment="The whole exports of provisioned tenants; empty elsewhere",
    )
    op.create_index("ix_whole_exports_tenant", "whole_exports", ["tenant_id", "asked_at"])
    op.create_index("ix_whole_exports_there", "whole_exports", ["id"], postgresql_where=sa.text("removed_at IS NULL"))
    op.create_index("ix_whole_exports_try_at", "whole_exports", ["try_at"])


def downgrade() -> None:
    op.drop_table("whole_exports")
