# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A discovery event keeps the SHA-256 of the bytes its signature covered.

`discovery_events.content_sha256` holds the SHA-256 (64 lower-case hex
characters) of the canonical JSON the collector's Ed25519 signature was
verified over. Ingest uses it to tell a retry (same bytes: `duplicate`) from a
conflicting replay of an `event_id` (different bytes: refused), and it is the
verification record kept in place of the raw body, which `payload` stores
redacted (Shadow AI Discovery: what is stored).

No data is migrated: an installation starts from scratch, so the column is
required from the start. The downgrade drops the column.

Revision ID: a024_discovery_event_hash
Revises: a023_host_fact_sources
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a024_discovery_event_hash"
down_revision: Union[str, None] = "a023_host_fact_sources"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "discovery_events"
CHECK = "ck_discovery_events_content_sha256"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("content_sha256", sa.String(length=64), nullable=False))
    op.create_check_constraint(CHECK, TABLE, "content_sha256 ~ '^[0-9a-f]{64}$'")


def downgrade() -> None:
    op.drop_constraint(CHECK, TABLE, type_="check")
    op.drop_column(TABLE, "content_sha256")
