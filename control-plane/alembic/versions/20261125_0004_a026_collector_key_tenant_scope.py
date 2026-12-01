# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A collector key id is unique per tenant, not globally.

`collector_keys` was keyed by `key_id` alone, so registering a key id that
another tenant already used answered 409 and told the caller that id existed
elsewhere. The primary key becomes `(tenant_id, key_id)`; ingest already looks
a key up by both. `ix_collector_keys_tenant` goes: the primary key leads with
`tenant_id`.

No data is migrated: an installation starts from scratch. The downgrade fails
while two tenants hold the same key id (it deletes nothing to pass).

Revision ID: a026_collector_key_tenant_scope
Revises: a025_discovery_gateway_evidence
Create Date: 2026-11-25
"""
from typing import Sequence, Union

from alembic import op

revision: str = "a026_collector_key_tenant_scope"
down_revision: Union[str, None] = "a025_discovery_gateway_evidence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "collector_keys"
PK = "collector_keys_pkey"


def upgrade() -> None:
    op.drop_index("ix_collector_keys_tenant", table_name=TABLE)
    op.drop_constraint(PK, TABLE, type_="primary")
    op.create_primary_key(PK, TABLE, ["tenant_id", "key_id"])


def downgrade() -> None:
    op.drop_constraint(PK, TABLE, type_="primary")
    op.create_primary_key(PK, TABLE, ["key_id"])
    op.create_index("ix_collector_keys_tenant", TABLE, ["tenant_id"], unique=False)
