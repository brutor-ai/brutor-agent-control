# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A discovered asset is governed only on gateway evidence.

A config match alone is `registered_not_observed`; `governed` needs the
gateway's own telemetry on the matched route inside the asset's observation
window. `discovered_assets.governance_status` widens to hold the new status
(String(16) -> String(32)), and `gateway_observed_at` records the latest
gateway request behind a `governed` verdict.

No data is migrated: an installation starts from scratch. The downgrade
fails while an asset holds a status longer than 16 characters (it deletes
nothing to pass).

Revision ID: a025_discovery_gateway_evidence
Revises: a024_discovery_event_hash
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a025_discovery_gateway_evidence"
down_revision: Union[str, None] = "a024_discovery_event_hash"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "discovered_assets"


def upgrade() -> None:
    op.alter_column(
        TABLE, "governance_status",
        existing_type=sa.String(16), type_=sa.String(32),
        existing_nullable=False, existing_server_default="unknown",
    )
    op.add_column(TABLE, sa.Column("gateway_observed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column(TABLE, "gateway_observed_at")
    op.alter_column(
        TABLE, "governance_status",
        existing_type=sa.String(32), type_=sa.String(16),
        existing_nullable=False, existing_server_default="unknown",
    )
