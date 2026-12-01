# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Record references keyed by the keyring.

`ai_system_record_access` keeps a record reference made with the keyring's
`record-ref` purpose: `record_ref` is the reference under the version that
was encrypting, `record_ref_kid` names that version (a retirement is refused
while a row cites it), and `record_refs` holds the reference under every
version that decrypted when the row was written (the cited one included),
so a count of distinct records over a window that spans a rotation matches
one record under one version. The three are set together or not at all.

No data is migrated: an installation starts from scratch.

Revision ID: a021_record_ref_keyring
Revises: pde_06_tenant_hold_limits
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a021_record_ref_keyring"
down_revision: Union[str, None] = "pde_06_tenant_hold_limits"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision does not change when the application does.
REFS_CHECK = (
    "(record_ref IS NULL AND record_ref_kid IS NULL AND record_refs IS NULL) OR "
    "COALESCE(record_ref ~ '^[0-9a-f]{64}$' AND record_ref_kid ~ '^[a-z][a-z0-9-]{2,15}$' "
    "AND jsonb_typeof(record_refs) = 'object' "
    "AND record_refs ->> record_ref_kid = record_ref, false)"
)


def upgrade() -> None:
    op.add_column(
        "ai_system_record_access",
        sa.Column("record_ref_kid", sa.String(length=16), nullable=True,
                  comment="The keyring version the reference cites"),
    )
    op.add_column(
        "ai_system_record_access",
        sa.Column("record_refs", postgresql.JSONB(astext_type=sa.Text()), nullable=True,
                  comment="The reference under every version that decrypted, by key id"),
    )
    op.create_check_constraint("ck_record_access_refs", "ai_system_record_access", REFS_CHECK)
    op.create_index("ix_record_access_ref_kid", "ai_system_record_access", ["record_ref_kid"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_record_access_ref_kid", table_name="ai_system_record_access")
    op.drop_constraint("ck_record_access_refs", "ai_system_record_access", type_="check")
    op.drop_column("ai_system_record_access", "record_refs")
    op.drop_column("ai_system_record_access", "record_ref_kid")
