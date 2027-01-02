# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""AI Systems that a tenant's plan has paused (Enterprise).

`resource_groups.paused_by_plan`: the plan holds fewer AI Systems in production
than the tenant has, and this is one it holds back. Everything that acts in the
group, or in a group below it, is refused. `resource_groups.plan_keep_order`:
the place the tenant's administrators gave the system among those that are to
stay on. NULL in both for every group of an installation whose tenants have no
plan.

`video_generation_jobs.resource_group_id`: the group a job was accepted in, so
that one that waits can be held back with its group, as a batch job is.

New columns that may be NULL with no default: the release before this one runs
on the changed schema. The index holds the paused groups only, so it is empty
nearly everywhere.

Revision ID: lim1_ai_system_pause
Revises: inv1_admin_invitations
Create Date: 2026-12-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "lim1_ai_system_pause"
down_revision: Union[str, None] = "inv1_admin_invitations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

INDEX = "ix_resource_groups_paused_by_plan"
VIDEO_KEY = "video_generation_jobs_resource_group_id_fkey"


def upgrade() -> None:
    op.add_column("resource_groups", sa.Column(
        "paused_by_plan", sa.Boolean(), nullable=True,
        comment="Held back by the tenant's plan, with every group below it; no administrator changes it. NULL: not paused",
    ))
    op.add_column("resource_groups", sa.Column(
        "plan_keep_order", sa.Integer(), nullable=True,
        comment="The system's place among those the tenant wants to stay on when its plan holds fewer. NULL: not chosen",
    ))
    op.add_column("video_generation_jobs", sa.Column(
        "resource_group_id", sa.String(length=255),
        sa.ForeignKey("resource_groups.id", ondelete="SET NULL", name=VIDEO_KEY), nullable=True,
        comment="The resource group the job was accepted in. NULL: not recorded, or the group is gone.",
    ))
    op.create_index(INDEX, "resource_groups", ["tenant_id"], unique=False, postgresql_where=sa.text("paused_by_plan"))


def downgrade() -> None:
    op.drop_index(INDEX, table_name="resource_groups")
    op.drop_column("video_generation_jobs", "resource_group_id")
    op.drop_column("resource_groups", "plan_keep_order")
    op.drop_column("resource_groups", "paused_by_plan")
