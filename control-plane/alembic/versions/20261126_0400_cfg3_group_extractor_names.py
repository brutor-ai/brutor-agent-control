# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Configuration as code: the natural keys of groups, AI Systems and fact extractors.

Configuration as code names a resource group and an AI System (a group of
type `ai_system`) by its name, and a fact extractor by its name within its
AI System:

* `uq_resource_groups_tenant_name` (tenant, name) replaces the per-parent
  `uix_end_user_groups_tenant_parent_name` (tenant, parent, name): a group's
  name names one group of the tenant, whatever its type and place;
* `run_fact_extractors.name`, unique per AI System
  (`uq_run_fact_extractors_name`), a slug (`ck_run_fact_extractors_name`).

A run policy's id is its name already, unique per AI System (the primary
key `pk_run_policies`).

No data is migrated: an installation starts from scratch.

Revision ID: cfg3_group_extractor_names
Revises: lcs1_ai_system_lifecycle_stage
Create Date: 2026-11-26
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.constants.run_policies import FACT_EXTRACTOR_NAME_PATTERN

revision: str = "cfg3_group_extractor_names"
down_revision: Union[str, None] = "lcs1_ai_system_lifecycle_stage"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.drop_constraint("uix_end_user_groups_tenant_parent_name", "resource_groups", type_="unique")
    op.create_unique_constraint("uq_resource_groups_tenant_name", "resource_groups", ["tenant_id", "name"])
    op.add_column(
        "run_fact_extractors",
        sa.Column(
            "name", sa.String(length=64), nullable=False,
            comment="The extractor's name: unique per AI System (configuration as code names it)",
        ),
    )
    op.create_unique_constraint(
        "uq_run_fact_extractors_name", "run_fact_extractors", ["tenant_id", "group_id", "name"],
    )
    op.create_check_constraint(
        "ck_run_fact_extractors_name", "run_fact_extractors", f"name ~ '{FACT_EXTRACTOR_NAME_PATTERN}'",
    )


def downgrade() -> None:
    op.drop_constraint("ck_run_fact_extractors_name", "run_fact_extractors", type_="check")
    op.drop_constraint("uq_run_fact_extractors_name", "run_fact_extractors", type_="unique")
    op.drop_column("run_fact_extractors", "name")
    op.drop_constraint("uq_resource_groups_tenant_name", "resource_groups", type_="unique")
    op.create_unique_constraint(
        "uix_end_user_groups_tenant_parent_name", "resource_groups", ["tenant_id", "parent_group_id", "name"],
    )
