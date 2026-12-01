# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A TOTP code is good once.

`totp_last_step` on `system_admins`, `tenant_admins` and `end_users` holds
the RFC 6238 time step of the last TOTP code accepted for the account. A
code of that step or an earlier one is refused (RFC 6238 §5.2), so a code
someone saw cannot be used again inside its window. It is set by one
conditional UPDATE, so two requests racing with one code accept it once.

No data is migrated: an installation starts from scratch.

Revision ID: a022_totp_last_step
Revises: a021_record_ref_keyring
Create Date: 2026-11-25
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a022_totp_last_step"
down_revision: Union[str, None] = "a021_record_ref_keyring"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ("system_admins", "tenant_admins", "end_users")
COMMENT = (
    "The RFC 6238 time step of the last TOTP code accepted: a code of that step or an "
    "earlier one is refused (a code is good once)"
)


def upgrade() -> None:
    for table in TABLES:
        op.add_column(table, sa.Column("totp_last_step", sa.BigInteger(), nullable=True, comment=COMMENT))


def downgrade() -> None:
    for table in TABLES:
        op.drop_column(table, "totp_last_step")
