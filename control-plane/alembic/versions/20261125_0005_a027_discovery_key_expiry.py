# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Collector keys expire and rotate.

`collector_keys.expires_at` (required: a key that never expires is a key
nobody rotates; ingest refuses a key past it) and `superseded_by` (the key id
a key was rotated to; the old key stays valid for the rotation's overlap,
which shortened its `expires_at`).

No data is migrated: an installation starts from scratch, so the table is
empty when `expires_at` is added NOT NULL.

Revision ID: a027_discovery_key_expiry
Revises: a026_collector_key_tenant_scope
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a027_discovery_key_expiry"
down_revision: Union[str, None] = "a026_collector_key_tenant_scope"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "collector_keys"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.add_column(TABLE, sa.Column("superseded_by", sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column(TABLE, "superseded_by")
    op.drop_column(TABLE, "expires_at")
