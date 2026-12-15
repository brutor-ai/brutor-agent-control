# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Audit attribution: `channel` and `client` on both admin audit trails.

* `channel` (NOT NULL): the channel of the credential the action came
  through, decided by the server (`app/core/audit_attribution.py`). The
  database accepts the five channels, and `unrecorded`: a row written before
  the channel was recorded (an earlier release's), which the server never
  decides for a new row.
* `client`: the client's own label (`X-Brutor-Client`), at most 128
  characters of a product token and its comment. Self-reported.
* An index on each for the trail's filters and facets (per tenant on the
  tenants' trail).

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
empty audit trails (a NOT NULL column without a default), so it is changed
in place rather than followed by another: no installation can have applied
it to rows it would now treat differently. Each trail's rows get `channel` =
`unrecorded` before the column becomes NOT NULL.

Revision ID: aud1_audit_attribution
Revises: rcv1_received_partner_card
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "aud1_audit_attribution"
down_revision: Union[str, None] = "rcv1_received_partner_card"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code
# (`tests/test_aud1_audit_attribution_migration.py` holds them equal).
CHANNELS = ("api_token", "cli", "console", "service_account", "system")
#: The channel of a row written before the channel was recorded.
UNRECORDED = "unrecorded"
MAX_CLIENT_LEN = 128
CLIENT_PATTERN = r"^[A-Za-z0-9._:/;=()+,-]+( [A-Za-z0-9._:/;=()+,-]+)*$"

CHANNEL_COMMENT = (
    "Verified: the channel of the credential the action came through, decided by the server "
    "(console, cli, api_token, service_account, system)"
)
CLIENT_COMMENT = (
    "Self-reported: the client's own label (X-Brutor-Client), bounded; a label, never an identity"
)

TRAILS = {
    # table: (channel index, client index, the index's leading columns)
    "tenant_admin_audit_logs": (
        "ix_tenant_admin_audit_logs_tenant_channel", "ix_tenant_admin_audit_logs_tenant_client", ["tenant_id"],
    ),
    "system_admin_audit_logs": (
        "ix_system_admin_audit_logs_channel", "ix_system_admin_audit_logs_client", [],
    ),
}


def upgrade() -> None:
    allowed = ", ".join(f"'{c}'" for c in sorted((*CHANNELS, UNRECORDED)))
    for table, (channel_index, client_index, leading) in TRAILS.items():
        # Nullable first: the rows an earlier release wrote say so, then the
        # column is NOT NULL.
        op.add_column(table, sa.Column("channel", sa.String(20), nullable=True, comment=CHANNEL_COMMENT))
        op.execute(sa.text(f"UPDATE {table} SET channel = :unrecorded").bindparams(unrecorded=UNRECORDED))
        op.alter_column(table, "channel", existing_type=sa.String(20), nullable=False,
                        existing_comment=CHANNEL_COMMENT)
        op.add_column(table, sa.Column("client", sa.String(MAX_CLIENT_LEN), nullable=True, comment=CLIENT_COMMENT))
        op.create_check_constraint(f"ck_{table}_channel", table, f"channel IN ({allowed})")
        op.create_check_constraint(f"ck_{table}_client", table, f"client ~ '{CLIENT_PATTERN}'")
        op.create_index(channel_index, table, [*leading, "channel", "timestamp"])
        op.create_index(client_index, table, [*leading, "client", "timestamp"])


def downgrade() -> None:
    for table, (channel_index, client_index, _leading) in TRAILS.items():
        op.drop_index(client_index, table_name=table)
        op.drop_index(channel_index, table_name=table)
        op.drop_constraint(f"ck_{table}_client", table, type_="check")
        op.drop_constraint(f"ck_{table}_channel", table, type_="check")
        op.drop_column(table, "client")
        op.drop_column(table, "channel")
