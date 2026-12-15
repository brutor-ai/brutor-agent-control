# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""An AI System always has a lifecycle stage.

`ck_resource_groups_ai_system_lifecycle_stage`: a resource group of type
AI System has a non-null `lifecycle_stage`. Every AI System is born
`proposed` and moves only through the lifecycle gate; other group types
keep the column as free documentation. The ORM defaults a stage for every
writer that goes through it; this holds the rule for the rest.

An installation of 0.11.33 that holds data is upgraded with it (by a
package's `./docker-start.sh --upgrade-from`). This revision was released
(0.11.34) saying "No data is migrated"; as released it could only succeed on
AI Systems that all had a stage, so it is changed in place rather than
followed by another: no installation can have applied it to rows it would
now treat differently. An AI System an earlier release left without one is
`proposed`, as every AI System is born: the gateway read no stage as not in
production, and so it reads `proposed`.

Revision ID: lcs1_ai_system_lifecycle_stage
Revises: cfg2_model_server_names
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "lcs1_ai_system_lifecycle_stage"
down_revision: Union[str, None] = "cfg2_model_server_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Written out: a revision is a fixed record, not a reader of today's code.
AI_SYSTEM_STAGE_CHECK = (
    "group_type IS NULL OR group_type <> 'AI_SYSTEM' OR lifecycle_stage IS NOT NULL"
)
COMMENT = (
    "Governance lifecycle: proposed|approved|active|deprecated|retired. "
    "Always set on an AI System (born proposed); documentation on other group types"
)
PREVIOUS_COMMENT = "Governance lifecycle: proposed|approved|active|deprecated|retired"


def upgrade() -> None:
    op.execute(
        "UPDATE resource_groups SET lifecycle_stage = 'proposed' "
        "WHERE group_type = 'AI_SYSTEM' AND lifecycle_stage IS NULL"
    )
    op.create_check_constraint(
        "ck_resource_groups_ai_system_lifecycle_stage", "resource_groups", AI_SYSTEM_STAGE_CHECK
    )
    op.alter_column(
        "resource_groups", "lifecycle_stage", existing_type=sa.String(32), existing_nullable=True,
        comment=COMMENT, existing_comment=PREVIOUS_COMMENT,
    )


def downgrade() -> None:
    op.alter_column(
        "resource_groups", "lifecycle_stage", existing_type=sa.String(32), existing_nullable=True,
        comment=PREVIOUS_COMMENT, existing_comment=COMMENT,
    )
    op.drop_constraint("ck_resource_groups_ai_system_lifecycle_stage", "resource_groups", type_="check")
