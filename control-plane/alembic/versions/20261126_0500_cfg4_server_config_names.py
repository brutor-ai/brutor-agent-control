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

No data is migrated: an installation starts from scratch.

Revision ID: cfg4_server_config_names
Revises: cfg3_group_extractor_names
Create Date: 2026-11-26
"""
from typing import Sequence, Union

from alembic import op

revision: str = "cfg4_server_config_names"
down_revision: Union[str, None] = "cfg3_group_extractor_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("server_configs") as batch:
        batch.drop_constraint("uq_server_config_tenant_server_client_name", type_="unique")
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
