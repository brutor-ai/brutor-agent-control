# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An AI System may refuse a skill version its contract does not declare.

`resource_groups.enforce_declared_skills`: on an AI System, the Core Gateway
refuses to serve or run a skill whose resolved version or content hash the
system's active contract does not declare (proxy subtype
`skill_contract_undeclared`) instead of only flagging it on the record. It is
folded into the contract closure when on (`ai_system.enforce_declared_skills`),
so the gateway enforces what an approver signed, and turning it off is a
widening the approver reads.

No data is migrated: an installation starts from scratch. The downgrade drops
the column.

Revision ID: skl2b_evidence
Revises: skl1_conformance
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "skl2b_evidence"
down_revision: Union[str, None] = "skl1_conformance"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "resource_groups",
        sa.Column(
            "enforce_declared_skills",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
            comment=(
                "AI Systems only: refuse a skill version or content hash the active "
                "contract does not declare"
            ),
        ),
    )


def downgrade() -> None:
    op.drop_column("resource_groups", "enforce_declared_skills")
