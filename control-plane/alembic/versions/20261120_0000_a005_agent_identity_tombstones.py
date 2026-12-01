# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent identity tombstones: a deleted identity keeps its row.

Deleting an agent identity through the admin API leaves its row as a
tombstone (`status` `deleted`, with `deleted_at` and `deleted_by`): runs,
approval history, observed releases, keys, holds and the evidence chain
reference the identity by its id, and every one of them stays resolvable
and verifiable. A tombstone never authenticates (it is not `active`, and it
is disabled and revoked), and it no longer reserves its name or its
workload subject: the two unique constraints become unique indexes over the
identities that are not deleted.

* `agent_identities.deleted_at`, `deleted_by`;
* `ck_agent_identities_deleted`: `deleted_at` is set exactly when the status
  is `deleted`;
* `uix_agent_identities_tenant_name` and `uix_agent_identities_idp_subject`:
  partial unique indexes `WHERE deleted_at IS NULL`, in place of the
  constraints of the same names.

No data is migrated.

Revision ID: a005_agent_identity_tombstones
Revises: a004_skill_source_credentials
Create Date: 2026-11-20
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a005_agent_identity_tombstones"
down_revision: Union[str, None] = "a004_skill_source_credentials"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "agent_identities",
        sa.Column(
            "deleted_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When the identity was deleted; set exactly when status is deleted (a tombstone)",
        ),
    )
    op.add_column(
        "agent_identities",
        sa.Column(
            "deleted_by",
            sa.String(length=255),
            nullable=True,
            comment="The administrator who deleted the identity",
        ),
    )
    op.create_check_constraint(
        "ck_agent_identities_deleted",
        "agent_identities",
        "(status = 'deleted') = (deleted_at IS NOT NULL)",
    )
    op.drop_constraint("uix_agent_identities_tenant_name", "agent_identities", type_="unique")
    op.drop_constraint("uix_agent_identities_idp_subject", "agent_identities", type_="unique")
    op.create_index(
        "uix_agent_identities_tenant_name",
        "agent_identities",
        ["tenant_id", "name"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "uix_agent_identities_idp_subject",
        "agent_identities",
        ["idp_server_id", "idp_subject"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("uix_agent_identities_idp_subject", table_name="agent_identities")
    op.drop_index("uix_agent_identities_tenant_name", table_name="agent_identities")
    op.create_unique_constraint("uix_agent_identities_idp_subject", "agent_identities", ["idp_server_id", "idp_subject"])
    op.create_unique_constraint("uix_agent_identities_tenant_name", "agent_identities", ["tenant_id", "name"])
    op.drop_constraint("ck_agent_identities_deleted", "agent_identities", type_="check")
    op.drop_column("agent_identities", "deleted_by")
    op.drop_column("agent_identities", "deleted_at")
