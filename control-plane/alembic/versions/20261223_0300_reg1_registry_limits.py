# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""How much a tenant may keep in its part of the MCP Registry (Enterprise).

`tenants.max_registry_connections`, `max_registry_servers` and
`max_registry_mirrored_servers`: read and enforced by the registry, which has
a number of its own for a tenant without one (NULL). The registry's own tables
are not this chain's: it makes and changes them at its start.

Revision ID: reg1_registry_limits
Revises: cld2_provisioning
Create Date: 2026-12-23
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "reg1_registry_limits"
down_revision: Union[str, None] = "cld2_provisioning"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COLUMNS = (
    ("max_registry_connections", "Upstream registries the tenant may connect in its own MCP Registry (null = the registry's own limit)"),
    ("max_registry_servers", "Servers the tenant may publish in its own MCP Registry (null = the registry's own limit)"),
    ("max_registry_mirrored_servers", "Servers the tenant's registry connections may bring in, all together (null = the registry's own limit)"),
)


def upgrade() -> None:
    for name, comment in COLUMNS:
        op.add_column("tenants", sa.Column(name, sa.Integer(), nullable=True, comment=comment))


def downgrade() -> None:
    for name, _comment in reversed(COLUMNS):
        op.drop_column("tenants", name)
