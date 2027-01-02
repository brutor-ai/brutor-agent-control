# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a tenant's plan gives of each Enterprise feature.

* `tenants.plan_features`: Enterprise feature id -> `on`, `read_only`, `off`.
* `tenants.plan_features_seeded`: the features whose first contents (a
  default cache, the registries) the tenant has received.
* `edition_marker.cloud_mode_at`: when this database was first used with
  tenants' plans in force.

Only additions: three columns that may be NULL, with no default. The release
before this one runs on the changed schema (it names every column it writes
and reads none of these), so old and new replicas can run side by side while
an installation that keeps its data is updated, and no table is rewritten or
locked for longer than the catalog change. NULL is what every row holds until
a plan is written; no data migration.

Revision ID: cld1_plan_features
Revises: rgc1_drop_unread_rg_columns
Create Date: 2026-12-23
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "cld1_plan_features"
down_revision: Union[str, None] = "rgc1_drop_unread_rg_columns"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("tenants", sa.Column(
        "plan_features", postgresql.JSONB(), nullable=True,
        comment="Enterprise feature id -> on, read_only or off, as the tenant's plan says. "
                "NULL where tenants have no plan",
    ))
    op.add_column("tenants", sa.Column(
        "plan_features_seeded", postgresql.JSONB(), nullable=True,
        comment="The Enterprise feature ids whose first contents the tenant has received (a list): "
                "each once, when its plan first switches the feature on",
    ))
    op.add_column("edition_marker", sa.Column(
        "cloud_mode_at", sa.DateTime(timezone=True), nullable=True,
        comment="When the control plane first started here with tenants' plans in force (set once); "
                "from then on it starts in no other way. NULL: never",
    ))


def downgrade() -> None:
    op.drop_column("edition_marker", "cloud_mode_at")
    op.drop_column("tenants", "plan_features_seeded")
    op.drop_column("tenants", "plan_features")
