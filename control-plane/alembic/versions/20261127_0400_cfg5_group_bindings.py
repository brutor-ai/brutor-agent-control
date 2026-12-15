# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Group bindings: derived routing-group members, unique virtual-server names.

* `resource_group_llm_models.bound_via_routing_group_id`: a row the
  routing-group bindings derive (the group binds the routing group's
  virtual model and the model is a member of it). Cascades with the routing
  group; `ck_rg_llm_models_derived` keeps a derived row out of the portal's
  picker and apart from a feature's `auto_bound` row.
* `uq_virtual_servers_tenant_name`: a virtual server's name is unique in its
  tenant (groups and configuration documents name it), in place of the
  plain lookup index.

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
a tenant whose virtual servers had distinct names, so it is changed in place
rather than followed by another: no installation can have applied it to rows
it would now treat differently. A name two virtual servers shared is made
unique (`upgrade_backfill`).

Revision ID: cfg5_group_bindings
Revises: pc1_prompt_cache_binding_keys
Create Date: 2026-11-27
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database.upgrade_backfill import rename_duplicates

revision: str = "cfg5_group_bindings"
down_revision: Union[str, None] = "pc1_prompt_cache_binding_keys"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLE = "resource_group_llm_models"
COLUMN = "bound_via_routing_group_id"


def upgrade() -> None:
    with op.batch_alter_table(TABLE) as batch:
        batch.add_column(sa.Column(
            COLUMN, sa.String(length=100), nullable=True,
            comment="Derived: bound because the group binds this routing group and the model is its member. "
                    "Removed when either ends; a direct or feature binding is never derived.",
        ))
        batch.create_foreign_key("fk_rg_llm_models_bound_via", "llm_routing_group", [COLUMN], ["id"],
                                 ondelete="CASCADE")
        batch.create_check_constraint(
            "ck_rg_llm_models_derived",
            "bound_via_routing_group_id IS NULL OR (auto_bound = false AND portal_visible = false)",
        )
    op.create_index("ix_rg_llm_models_bound_via", TABLE, [COLUMN], unique=False)

    op.drop_index("ix_virtual_servers_tenant_name", table_name="virtual_servers")
    rename_duplicates(op.get_bind(), "virtual_servers", ["tenant_id"])
    op.create_index("uq_virtual_servers_tenant_name", "virtual_servers", ["tenant_id", "name"], unique=True)


def downgrade() -> None:
    op.drop_index("uq_virtual_servers_tenant_name", table_name="virtual_servers")
    op.create_index("ix_virtual_servers_tenant_name", "virtual_servers", ["tenant_id", "name"], unique=False)

    op.drop_index("ix_rg_llm_models_bound_via", table_name=TABLE)
    with op.batch_alter_table(TABLE) as batch:
        batch.drop_constraint("ck_rg_llm_models_derived", type_="check")
        batch.drop_constraint("fk_rg_llm_models_bound_via", type_="foreignkey")
        batch.drop_column(COLUMN)
