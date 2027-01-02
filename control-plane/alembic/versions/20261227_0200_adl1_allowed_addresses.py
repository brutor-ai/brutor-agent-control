# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The private addresses the administrator allows while the installation runs.

One new table, `outbound_allowed_addresses`: the list of the page "Allowed
addresses", besides BRUTOR_OUTBOUND_ALLOW_HOSTS. Written by the Control Plane,
read by the Core Gateway, KB Connector Sync and the MCP Registry. It begins
empty, and nothing else changes.

Revision ID: adl1_allowed_addresses
Revises: lnk2_routing_group_key
Create Date: 2026-12-27
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "adl1_allowed_addresses"
down_revision: Union[str, None] = "lnk2_routing_group_key"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "outbound_allowed_addresses",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("address", sa.String(255), nullable=False, unique=True,
                  comment="Host name, *.domain, IP address or CIDR range"),
        sa.Column("reason", sa.String(500), nullable=False, comment="What it is for, as the administrator wrote it"),
        sa.Column("added_by", sa.String(255), nullable=False, comment="The administrator who added it, by name"),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True,
                  comment="From when it holds no more. NULL: it does not end"),
        sa.CheckConstraint("length(address) > 0 AND length(reason) > 0", name="ck_outbound_allowed_addresses_said"),
        comment="Private destinations allowed for the whole installation, besides BRUTOR_OUTBOUND_ALLOW_HOSTS",
    )


def downgrade() -> None:
    op.drop_table("outbound_allowed_addresses")
