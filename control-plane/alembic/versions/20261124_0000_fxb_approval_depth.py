# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An approval request stores the delegation depth of the step that raised it.

* `tool_approval_requests.originating_delegation_depth` (integer, NOT NULL,
  `>= 0`): the effective delegation depth the step that raised the hold acted
  at, a delegate's floor included. The gateway writes it when it raises the
  hold, and the decision row an approver's verdict writes sits one below it,
  read from the request itself rather than from the originating step's audit
  row. Every hold is raised by a step and every step has a depth, so the
  column has no default and no NULL.

Revision ID: fxb_approval_depth
Revises: fxb_guard_placeholder_key
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fxb_approval_depth"
down_revision: Union[str, None] = "fxb_guard_placeholder_key"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "tool_approval_requests",
        sa.Column(
            "originating_delegation_depth",
            sa.Integer(),
            nullable=False,
            comment=(
                "Effective delegation depth of the step that raised the hold; "
                "the decision row sits one below it"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_tool_approval_requests_delegation_depth",
        "tool_approval_requests",
        "originating_delegation_depth >= 0",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_tool_approval_requests_delegation_depth",
        "tool_approval_requests",
        type_="check",
    )
    op.drop_column("tool_approval_requests", "originating_delegation_depth")
