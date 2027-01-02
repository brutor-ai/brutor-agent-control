# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The change of root of the private networks: one new table.

`network_bridge_root_changes`: the statements by which an old root announces
the new one, as the issuer hands them out. See
`app/database/models/private_network.py`. It begins empty, and the release
before runs on the changed schema.

Revision ID: pvr1_root_changes
Revises: pvn1_private_networks
Create Date: 2026-12-28
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "pvr1_root_changes"
down_revision: Union[str, None] = "pvn1_private_networks"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "network_bridge_root_changes",
        sa.Column("new_root", sa.String(43), primary_key=True, comment="Fingerprint of the new root's key, base64url"),
        sa.Column("until", sa.DateTime(timezone=True), primary_key=True, comment="Until when the old root counts"),
        sa.Column("old_root", sa.String(43), nullable=False, comment="Fingerprint of the old root's key, which signed"),
        sa.Column("statement", sa.String(1024), nullable=False, comment="As it is handed out, base64url"),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        comment="Statements by which an old root of the network bridges announces the new one. No key is here",
    )


def downgrade() -> None:
    op.drop_table("network_bridge_root_changes")
