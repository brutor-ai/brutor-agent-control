# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Guardrail configurations: the revision of each row.

`guardrail_configs.revision`: 1 when a configuration is created, one more on
every saved change (the model maps it as SQLAlchemy's `version_id_col`, so two
writers of one read revision cannot both write, and a stale edit is refused
with 409). The gateway names it as the version of the configuration a check
ran, beside the configuration's id.

A Community table. No data is migrated: an installation starts from scratch.
This revision joins the two heads before it.

Revision ID: pde_05_guardrail_revisions
Revises: pde_04_policy_revisions
Create Date: 2026-11-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "pde_05_guardrail_revisions"
down_revision: Union[str, Sequence[str], None] = "pde_04_policy_revisions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CK_REVISION = "revision >= 1"


def upgrade() -> None:
    op.add_column(
        "guardrail_configs",
        sa.Column("revision", sa.Integer(), nullable=False, server_default=sa.text("1")),
    )
    op.create_check_constraint("ck_guardrail_configs_revision", "guardrail_configs", CK_REVISION)


def downgrade() -> None:
    op.drop_constraint("ck_guardrail_configs_revision", "guardrail_configs", type_="check")
    op.drop_column("guardrail_configs", "revision")
