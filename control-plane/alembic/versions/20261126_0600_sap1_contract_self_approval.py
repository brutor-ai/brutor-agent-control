# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A contract records whether its minter approved it.

`ai_system_contracts.self_approved` (NOT NULL, false by default): true when
the recorded approval is that of the person who minted the draft, which an
installation allows only with BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED. Set
with each approval, with the approver.

No data is migrated: an installation starts from scratch.

Revision ID: sap1_contract_self_approval
Revises: cfg4_server_config_names
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "sap1_contract_self_approval"
down_revision: Union[str, None] = "cfg4_server_config_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code
# (`tests/test_contract_self_approval.py` holds it equal to the model's).
SELF_APPROVED_COMMENT = (
    "The person who minted the draft approved it (allowed only on an installation with "
    "BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED); set with each approval, with the approver"
)


def upgrade() -> None:
    op.add_column("ai_system_contracts", sa.Column(
        "self_approved", sa.Boolean(), nullable=False, server_default=sa.false(),
        comment=SELF_APPROVED_COMMENT))


def downgrade() -> None:
    op.drop_column("ai_system_contracts", "self_approved")
