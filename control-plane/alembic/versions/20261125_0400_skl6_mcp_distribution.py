# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Standard distribution of Agent Skills and the MCP Skills extension (Beta).

* `agent_skills.allow_local_export` becomes `distribution_enabled`: the one
  per-version switch of standard distribution (the MCP Skills extension and
  the Portal's local install). Off by default.
* `agent_skill_distribution_clearances`: admission's distribution decision
  for one version and content hash, which the Core Gateway reads.
* `tenants.skills_mcp_extension`: the tenant's Agent Skills server offers the
  MCP Skills extension (`io.modelcontextprotocol/skills`, Beta). Off by
  default.
* The database's guarantees (`app/database/skill_distribution_ddl.py`): a
  clearance is forgotten when new scan evidence, an exception change or a
  new policy version arrives; its content hash is 64 lower-case hex.

No data is migrated: an installation starts from scratch.

Revision ID: skl6_mcp_distribution
Revises: skl5_activation

Chain (skills wave): ... -> skl3_lifecycle -> skl4_admission ->
skl4b_inventory -> skl5_activation -> skl5_activation (when it merges, this
revision's down_revision becomes skl5_activation) -> skl6_mcp_distribution.
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_distribution_ddl

revision: str = "skl6_mcp_distribution"
down_revision: Union[str, None] = "skl5_activation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_DISTRIBUTION_COMMENT = (
    "Standard distribution: when true, and while admission clears the version "
    "(agent_skill_distribution_clearances), callers who may use the skill may "
    "retrieve its complete files to run on their own host (the MCP Skills "
    "extension, the Portal's local install). Default off: governed remote "
    "execution only."
)
_OLD_COMMENT = (
    "When true, a group member may download this skill's bundle for install into a local agent "
    "(brutor skills install). Default off: server-side progressive disclosure stays the norm."
)


def upgrade() -> None:
    op.alter_column("agent_skills", "allow_local_export", new_column_name="distribution_enabled",
                    existing_type=sa.Boolean(), existing_nullable=False, existing_server_default="false",
                    comment=_DISTRIBUTION_COMMENT, existing_comment=_OLD_COMMENT)
    op.add_column("tenants", sa.Column(
        "skills_mcp_extension", sa.Boolean(), nullable=False, server_default="false",
        comment="Beta: the Agent Skills server offers the MCP Skills extension "
                "(io.modelcontextprotocol/skills, ext-skills v0.1.0). Default off"))
    op.create_table(
        "agent_skill_distribution_clearances",
        sa.Column("skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"),
                  primary_key=True, comment="The version (skill row) decided"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False, comment="The content hash the decision is for"),
        sa.Column("admitted", sa.Boolean(), nullable=False,
                  comment="Admission allows distribution (every requirement but separation of duties)"),
        sa.Column("policy_version", sa.Integer(), nullable=False,
                  comment="The tenant's admission policy version decided under"),
        sa.Column("scanner_versions", sa.JSON(), nullable=False, comment="The scanner versions pinned when decided"),
        sa.Column("refused", sa.JSON(), nullable=False, server_default=sa.text("'[]'"),
                  comment="The unsatisfied requirements: requirement, state, detail"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True,
                  comment="When an input ages out (evidence, an exception); NULL: none does"),
        sa.Column("decided_by", sa.String(255), nullable=True),
    )
    op.create_index("ix_agent_skill_distribution_clearances_tenant_id", "agent_skill_distribution_clearances",
                    ["tenant_id"])
    for statement in skill_distribution_ddl.INSTALL:
        op.execute(statement)


def downgrade() -> None:
    for statement in skill_distribution_ddl.UNINSTALL:
        op.execute(statement)
    op.drop_index("ix_agent_skill_distribution_clearances_tenant_id", table_name="agent_skill_distribution_clearances")
    op.drop_table("agent_skill_distribution_clearances")
    op.drop_column("tenants", "skills_mcp_extension")
    op.alter_column("agent_skills", "distribution_enabled", new_column_name="allow_local_export",
                    existing_type=sa.Boolean(), existing_nullable=False, existing_server_default="false",
                    comment=_OLD_COMMENT, existing_comment=_DISTRIBUTION_COMMENT)
