# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What an unfinished job of a provisioned tenant has to remember.

`cloud_jobs.work`: a deletion goes on after a stop, also when the tenant's own
row is gone, so the tenant's id and the ids its cache keys are named by are
kept with the job until it is completed. Ids only, and in no answer.

One new column that may be NULL with no default: the release before this one
runs on the changed schema.

Revision ID: del1_cloud_job_work
Revises: reg1_registry_limits
Create Date: 2026-12-24
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "del1_cloud_job_work"
down_revision: Union[str, None] = "reg1_registry_limits"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("cloud_jobs", sa.Column(
        "work", postgresql.JSONB(none_as_null=True), nullable=True,
        comment="What an unfinished job has to remember, ids only; in no answer. NULL once it is completed",
    ))


def downgrade() -> None:
    op.drop_column("cloud_jobs", "work")
