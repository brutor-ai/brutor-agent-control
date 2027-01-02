# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The files a skill version was imported from.

* `agent_skills.original_digest` and `original_bundle_digest`: the digest of
  the files as they came, and that of our form of them
  (`app/services/agent_skill_original.py`). Empty for the versions that are
  there: their import did not keep it. A sync of the source fills it when the
  repository still holds the version's files.
* `agent_skill_blocks.original_digest`: an entry holds for the original too.
* The functions that hold them (`app/database/skill_original_ddl.py`).

Revision ID: sod1_skill_original_digest
Revises: sbl1_skill_block_list
Create Date: 2026-12-30
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_original_ddl

revision: str = "sod1_skill_original_digest"
down_revision: Union[str, None] = "sbl1_skill_block_list"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("agent_skills", sa.Column(
        "original_digest", sa.String(71), nullable=True,
        comment="sha256:<hex> of the files the version was imported from, as they came (before the frontmatter "
                "was written anew); NULL: not imported, or not known"))
    op.add_column("agent_skills", sa.Column(
        "original_bundle_digest", sa.String(71), nullable=True,
        comment="The bundle digest our form of those files has: the original is this version's while it is its "
                "bundle_digest"))
    op.create_check_constraint(
        "ck_agent_skills_original_digest", "agent_skills",
        "(original_digest IS NULL) = (original_bundle_digest IS NULL) AND (original_digest IS NULL OR "
        "(original_digest ~ '^sha256:[0-9a-f]{64}$' AND original_bundle_digest ~ '^sha256:[0-9a-f]{64}$'))")
    op.create_index("ix_agent_skills_tenant_original_digest", "agent_skills", ["tenant_id", "original_digest"],
                    postgresql_where=sa.text("original_digest IS NOT NULL"))
    op.add_column("agent_skill_blocks", sa.Column(
        "original_digest", sa.String(71), nullable=True,
        comment="content_hash: the digest of the files the version was imported from, when it is known"))
    op.create_check_constraint(
        "ck_agent_skill_blocks_original_digest", "agent_skill_blocks",
        "original_digest IS NULL OR (kind = 'content_hash' AND original_digest ~ '^sha256:[0-9a-f]{64}$')")
    for statement in skill_original_ddl.INSTALL:
        op.execute(sa.text(statement))


def downgrade() -> None:
    for statement in skill_original_ddl.UNINSTALL:
        op.execute(sa.text(statement))
    op.drop_constraint("ck_agent_skill_blocks_original_digest", "agent_skill_blocks", type_="check")
    op.drop_column("agent_skill_blocks", "original_digest")
    op.drop_index("ix_agent_skills_tenant_original_digest", table_name="agent_skills")
    op.drop_constraint("ck_agent_skills_original_digest", "agent_skills", type_="check")
    op.drop_column("agent_skills", "original_bundle_digest")
    op.drop_column("agent_skills", "original_digest")
