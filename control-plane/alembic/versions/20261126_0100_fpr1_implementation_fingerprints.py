# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The implementation fingerprint no longer depends on a run's shape.

`ai_system_runs.implementation_fingerprint` hashed the run's first
User-Agent, MCP `clientInfo` and instruction fingerprint TOGETHER, so an
LLM-only run of an agent hashed differently from a tool run of the same
software, and the undeclared-change rule read the run's shape as a change.
It is replaced by `ai_system_runs.implementation_fingerprints`: per
component of the software surface (`user_agent.<surface>`, `mcp_client`,
`instructions`), the fingerprints of the distinct values the run presented.
Detection compares component by component.

No data migration (no backwards compatibility): the column is dropped and
the new one starts empty.

Revision ID: fpr1_implementation_fingerprints
Revises: skl6_mcp_distribution
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "fpr1_implementation_fingerprints"
down_revision: Union[str, None] = "skl6_mcp_distribution"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COMMENT = (
    "{component: [sha256:...]} what the actor's software presented, per component "
    "(user_agent.<surface>, mcp_client, instructions); NULL when nothing"
)


def upgrade() -> None:
    op.drop_column("ai_system_runs", "implementation_fingerprint")
    op.add_column(
        "ai_system_runs",
        sa.Column("implementation_fingerprints", postgresql.JSONB(astext_type=sa.Text()),
                  nullable=True, comment=COMMENT),
    )


def downgrade() -> None:
    op.drop_column("ai_system_runs", "implementation_fingerprints")
    op.add_column(
        "ai_system_runs",
        sa.Column("implementation_fingerprint", sa.String(length=71), nullable=True,
                  comment="sha256: + 64 hex over the first action's UA, MCP clientInfo and "
                          "instruction fingerprint"),
    )
