# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An `mcp_tool` grant and an `mcp_input` argument policy name the server.

A grant or a policy on an MCP tool named the tool alone, so it governed every
server's tool of that name: an allow for one server's `delete_record` allowed
another's. A target now names its server, `<server id>/<tool>`
(`app/services/mcp_targets.py`), and the schema refuses one that does not:
`ck_agent_grants_mcp_target` and `ck_argument_policies_mcp_target`.

No data migration (no backwards compatibility): an installation starts from
scratch, with no row to rewrite.

Revision ID: mct1_mcp_server_targets
Revises: fpr1_implementation_fingerprints
Create Date: 2026-11-27
"""
from typing import Sequence, Union

from alembic import op

from app.services.mcp_targets import GRANT_TARGET_CHECK, POLICY_TARGET_CHECK

revision: str = "mct1_mcp_server_targets"
down_revision: Union[str, None] = "fpr1_implementation_fingerprints"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_check_constraint("ck_agent_grants_mcp_target", "agent_grants", GRANT_TARGET_CHECK)
    op.create_check_constraint(
        "ck_argument_policies_mcp_target", "argument_policies", POLICY_TARGET_CHECK
    )


def downgrade() -> None:
    op.drop_constraint("ck_argument_policies_mcp_target", "argument_policies", type_="check")
    op.drop_constraint("ck_agent_grants_mcp_target", "agent_grants", type_="check")
