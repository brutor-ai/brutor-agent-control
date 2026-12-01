# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A tenant's own hold limit.

`tenants.acs_response_hold_tenant_bytes`: the bytes, in memory and on disk
together, all of the tenant's held streamed responses may hold at once on one
gateway process. NULL is the installation's default (the gateway's
environment); a system administrator sets a tenant's own value, CHECKed from
16 MiB (one whole held stream at its default bound) to 256 MiB (the default
memory budget of a gateway process).

No data is migrated: every existing tenant states nothing.

Revision ID: pde_06_tenant_hold_limits
Revises: pde_05_guardrail_revisions
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "pde_06_tenant_hold_limits"
down_revision: Union[str, None] = "pde_05_guardrail_revisions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The bounds, written out: a revision does not change when the application does.
BYTES_CHECK = (
    "acs_response_hold_tenant_bytes IS NULL OR "
    "(acs_response_hold_tenant_bytes >= 16777216 AND acs_response_hold_tenant_bytes <= 268435456)"
)


def upgrade() -> None:
    op.add_column("tenants", sa.Column(
        "acs_response_hold_tenant_bytes", sa.BigInteger(), nullable=True,
        comment=(
            "Bytes, in memory and on disk, this tenant's held streamed responses may hold at once "
            "on one gateway process (16777216 to 268435456). NULL = the installation's default"
        ),
    ))
    op.create_check_constraint("ck_tenants_acs_response_hold_tenant_bytes", "tenants", BYTES_CHECK)


def downgrade() -> None:
    op.drop_constraint("ck_tenants_acs_response_hold_tenant_bytes", "tenants", type_="check")
    op.drop_column("tenants", "acs_response_hold_tenant_bytes")
