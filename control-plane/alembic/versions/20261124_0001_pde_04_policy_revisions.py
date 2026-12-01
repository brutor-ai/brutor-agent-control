# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent grants and argument policies: the revision of each row.

`agent_grants.revision` and `argument_policies.revision`: 1 when a row is
created, one more on every write (the models map it as SQLAlchemy's
`version_id_col`, so two writers of one read revision cannot both write and
a stale edit is refused with 409). The gateway names a grant's and every
judging argument policy's revision beside its id in its decisions and
receipts.

Both are Community tables. No data is migrated: an installation starts from
scratch.

Revision ID: pde_04_policy_revisions
Revises: pde_03_acs_attachments
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "pde_04_policy_revisions"
down_revision: Union[str, None] = "pde_03_acs_attachments"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CK_REVISION = "revision >= 1"
TABLES = ("agent_grants", "argument_policies")


def upgrade() -> None:
    for table in TABLES:
        op.add_column(
            table,
            sa.Column("revision", sa.Integer(), nullable=False, server_default=sa.text("1")),
        )
        op.create_check_constraint(f"ck_{table}_revision", table, CK_REVISION)


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_constraint(f"ck_{table}_revision", table, type_="check")
        op.drop_column(table, "revision")
