# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""When a customer last changed which of its AI Systems run (Enterprise).

`cloud_tenants.ai_systems_swapped_at`: while a plan has AI Systems paused, the
customer may change which ones run once in 24 hours, counted from here. NULL
for every customer that never did.

A new column that may be NULL with no default: the release before this one runs
on the changed schema.

Revision ID: lim2_ai_system_swap
Revises: lim1_ai_system_pause
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "lim2_ai_system_swap"
down_revision: Union[str, None] = "lim1_ai_system_pause"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cloud_tenants", sa.Column(
        "ai_systems_swapped_at", sa.DateTime(timezone=True), nullable=True,
        comment="When its administrators last changed which AI Systems run while the plan has some paused. NULL: never",
    ))


def downgrade() -> None:
    op.drop_column("cloud_tenants", "ai_systems_swapped_at")
