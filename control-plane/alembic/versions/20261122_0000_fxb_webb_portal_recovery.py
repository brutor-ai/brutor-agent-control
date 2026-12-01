# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Portal end users' recovery codes are rows of their own.

* `end_user_recovery_codes`: the codes an end user is given when two-factor
  authentication is enabled (and again when they regenerate them), each
  stored as a SHA-256 of the tenant, the user and the code, never the code;
  each is good once. Spending one is a single conditional UPDATE
  (`used_at IS NULL`), so two requests with the same code cannot both pass.
  The rows go with their user and their tenant.
* `end_users.backup_codes` goes: the bcrypt hashes in one JSON value could
  not be spent atomically, and every check cost ten bcrypts.

No data is migrated.

Revision ID: fxb_webb_portal_recovery
Revises: fxb_approval_depth
Create Date: 2026-11-22
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "fxb_webb_portal_recovery"
down_revision: Union[str, None] = "fxb_approval_depth"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "end_user_recovery_codes"


def upgrade() -> None:
    op.create_table(
        _TABLE,
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="The user's tenant"),
        sa.Column("end_user_id", sa.Integer(), nullable=False, comment="The end user the code is for"),
        sa.Column(
            "code_sha256", sa.String(length=64), nullable=False,
            comment="SHA-256 (hex) of the tenant, the user and the code; the code is never stored",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True, comment="When it was used; a used code is spent"),
        sa.CheckConstraint("code_sha256 ~ '^[0-9a-f]{64}$'", name="ck_end_user_recovery_codes_sha256"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["end_user_id"], ["end_users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        comment="Portal end users' 2FA recovery codes, hashed, each good once",
    )
    op.create_index("uix_end_user_recovery_codes_code", _TABLE, ["end_user_id", "code_sha256"], unique=True)
    op.create_index("ix_end_user_recovery_codes_user", _TABLE, ["tenant_id", "end_user_id"])
    op.drop_column("end_users", "backup_codes")


def downgrade() -> None:
    op.add_column(
        "end_users", sa.Column("backup_codes", sa.JSON(), nullable=True, comment="Hashed one-time backup codes")
    )
    op.drop_index("ix_end_user_recovery_codes_user", table_name=_TABLE)
    op.drop_index("uix_end_user_recovery_codes_code", table_name=_TABLE)
    op.drop_table(_TABLE)
