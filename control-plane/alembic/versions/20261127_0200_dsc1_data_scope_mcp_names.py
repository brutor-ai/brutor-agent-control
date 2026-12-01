# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A data-scope rule and an unscoped entry on an MCP tool name the server.

A rule (or an unscoped entry) named the MCP tool alone, so it governed every
server's tool of that name: a rule written for one server's `get_customer`
judged, recorded and refused another's. An MCP tool is now named by its
server, `<server id>/<tool>` (`app/database/models/ai_system_data_scope.py`),
and the schema refuses a name that is neither that nor a surface name
(`skill:`, `a2a:`, `model:`): `ck_data_scope_mcp_names`.

No data migration (no backwards compatibility): an installation starts from
scratch, with no row to rewrite.

Revision ID: dsc1_data_scope_mcp_names
Revises: mct1_mcp_server_targets
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op

from app.database.models.ai_system_data_scope import MCP_NAMES_CHECK

revision: str = "dsc1_data_scope_mcp_names"
down_revision: Union[str, None] = "mct1_mcp_server_targets"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_check_constraint("ck_data_scope_mcp_names", "ai_system_data_scopes", MCP_NAMES_CHECK)


def downgrade() -> None:
    op.drop_constraint("ck_data_scope_mcp_names", "ai_system_data_scopes", type_="check")
