# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Configuration as code: a server configuration's name names one per server.

An `MCPServer` document states its server configurations by name, and a
resource group binds one by its server and its name, so a name names one
configuration of a backend:

* `uq_server_configs_tenant_server_name` (tenant, MCP server, name) and
  `uq_server_configs_tenant_vserver_name` (tenant, virtual server, name)
  replace `uq_server_config_tenant_server_client_name` (tenant, server,
  OAuth client, name), under which two configurations of one server could
  share a name.

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
servers whose configurations had distinct names, so it is changed in place
rather than followed by another: no installation can have applied it to rows
it would now treat differently. A name two configurations of one server
shared is made unique (`upgrade_backfill`).

Revision ID: cfg4_server_config_names
Revises: cfg3_group_extractor_names
Create Date: 2026-11-26
"""
from typing import Sequence, Union

from alembic import op

from app.database.upgrade_backfill import rename_duplicates

revision: str = "cfg4_server_config_names"
down_revision: Union[str, None] = "cfg3_group_extractor_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("server_configs") as batch:
        batch.drop_constraint("uq_server_config_tenant_server_client_name", type_="unique")
    rename_duplicates(op.get_bind(), "server_configs", ["tenant_id", "mcp_server_id"])
    rename_duplicates(op.get_bind(), "server_configs", ["tenant_id", "virtual_server_id"])
    op.create_index("uq_server_configs_tenant_server_name", "server_configs",
                    ["tenant_id", "mcp_server_id", "name"], unique=True)
    op.create_index("uq_server_configs_tenant_vserver_name", "server_configs",
                    ["tenant_id", "virtual_server_id", "name"], unique=True)


def downgrade() -> None:
    op.drop_index("uq_server_configs_tenant_vserver_name", table_name="server_configs")
    op.drop_index("uq_server_configs_tenant_server_name", table_name="server_configs")
    with op.batch_alter_table("server_configs") as batch:
        batch.create_unique_constraint("uq_server_config_tenant_server_client_name",
                                       ["tenant_id", "mcp_server_id", "oauth_client_id", "name"])
