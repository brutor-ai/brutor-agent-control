# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What the issuer keeps of a bridge's connections: three new columns.

`network_bridges.serials_replaced`: certificates whose place another one took,
and since when; a connection with one of them is cut 15 minutes later.
`too_old_at`: when a relay refused the bridge because of its version.
`figures`: the last numbers the bridge said of itself. All begin empty, and the
release before runs on the changed schema.

Revision ID: pvc1_bridge_connections
Revises: pvr1_root_changes
Create Date: 2026-12-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "pvc1_bridge_connections"
down_revision: Union[str, None] = "pvr1_root_changes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("network_bridges", sa.Column(
        "serials_replaced", JSONB(none_as_null=True), nullable=True,
        comment="{serial: {at, told, cut}}: certificates whose place another took, since when, whether the customer was told, and whether a connection was cut"))
    op.add_column("network_bridges", sa.Column(
        "too_old_at", sa.DateTime(timezone=True), nullable=True, comment="When a relay refused it last because of its version"))
    op.add_column("network_bridges", sa.Column(
        "figures", JSONB(none_as_null=True), nullable=True,
        comment="{open_streams, refused_by_list, allow_entries}: what it said of itself last. Numbers only, no history"))


def downgrade() -> None:
    for column in ("figures", "too_old_at", "serials_replaced"):
        op.drop_column("network_bridges", column)
