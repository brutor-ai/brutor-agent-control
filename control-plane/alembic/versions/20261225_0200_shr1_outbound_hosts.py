# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The hosts beyond public ones that one tenant's settings may lead to
(Enterprise, only where an installation's tenants are strangers to each other).

`tenants.outbound_hosts`: written by the installation's staff, read by the
control plane, the gateway and KB Connector Sync. NULL and an empty list are the
same: public addresses only.

Revision ID: shr1_outbound_hosts
Revises: aud1_cloud_entra_applications
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "shr1_outbound_hosts"
down_revision: Union[str, None] = "aud1_cloud_entra_applications"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COMMENT = (
    "Hosts, addresses and networks beyond public ones that this tenant's settings may lead to: a list of "
    "{host, reason, added_by, added_at}. Read only where every tenant has a list of its own"
)


def upgrade() -> None:
    op.add_column("tenants", sa.Column("outbound_hosts", JSONB(none_as_null=True), nullable=True, comment=COMMENT))


def downgrade() -> None:
    op.drop_column("tenants", "outbound_hosts")
