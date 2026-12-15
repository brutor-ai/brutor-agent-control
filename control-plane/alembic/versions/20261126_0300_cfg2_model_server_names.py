# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Configuration as code: the natural keys of models and MCP servers.

Configuration as code names a model and an MCP server by its name
(`metadata.name`), so a name names one of each per tenant:

* `uq_llm_model_tenant_name` replaces `ix_llm_model_tenant_name`;
* `uq_mcp_servers_tenant_name` replaces `ix_mcp_servers_tenant_name`.

The admin API refused a duplicate model name in code only, and a duplicate
server name not at all. A provider's natural key, its slug, was unique
already (`uq_llm_providers_tenant_key`).

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
a tenant whose models and MCP servers had distinct names, so it is changed
in place rather than followed by another: no installation can have applied
it to rows it would now treat differently. A name two models, or two MCP
servers, shared is made unique (upgrade_backfill).

Revision ID: cfg2_model_server_names
Revises: cli1_cli_sessions_device_sod
Create Date: 2026-11-26
"""
from typing import Sequence, Union

from alembic import op

from app.database.upgrade_backfill import rename_duplicates

revision: str = "cfg2_model_server_names"
down_revision: Union[str, None] = "cli1_cli_sessions_device_sod"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # A name an earlier release let two models or two servers share
    # (upgrade_backfill).
    rename_duplicates(op.get_bind(), "llm_model", ["tenant_id"])
    rename_duplicates(op.get_bind(), "mcp_servers", ["tenant_id"])
    op.drop_index("ix_llm_model_tenant_name", table_name="llm_model")
    op.create_index("uq_llm_model_tenant_name", "llm_model", ["tenant_id", "name"], unique=True)
    op.drop_index("ix_mcp_servers_tenant_name", table_name="mcp_servers")
    op.create_index("uq_mcp_servers_tenant_name", "mcp_servers", ["tenant_id", "name"], unique=True)


def downgrade() -> None:
    op.drop_index("uq_mcp_servers_tenant_name", table_name="mcp_servers")
    op.create_index("ix_mcp_servers_tenant_name", "mcp_servers", ["tenant_id", "name"])
    op.drop_index("uq_llm_model_tenant_name", table_name="llm_model")
    op.create_index("ix_llm_model_tenant_name", "llm_model", ["tenant_id", "name"])
