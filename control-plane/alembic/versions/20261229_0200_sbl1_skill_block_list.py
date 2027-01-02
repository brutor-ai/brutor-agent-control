# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The block list for skills, and who used a version.

* `agent_skill_blocks`: the tenant's entries, by content hash or repository;
  lifted, never deleted (`app/database/skill_block_list_ddl.py`).
* `brutor_agent_skill_lifecycle_lock` once more: the deletion of a tenant may
  delete a revoked version, which it could not.
* `agent_skills.source_repository`: the one key of the repository a version
  was synchronised from, which the list compares. Filled here for the versions
  that are there: without it a block on their repository would pass them by.
* `agent_skill_executions.principal_ref` and `root_task_id`: who ran the
  script, and in which run. Executions before this have neither.
* Indexes by content hash on the executions, the activations and the
  proxy-log rows that handed a skill's content out.

Revision ID: sbl1_skill_block_list
Revises: sks1_skill_security
Create Date: 2026-12-29
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_block_list_ddl, skill_lifecycle_ddl
from app.services.repository_identity import key_or_text

revision: str = "sbl1_skill_block_list"
down_revision: Union[str, None] = "sks1_skill_security"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_BLOCKS = "agent_skill_blocks"
_LIVE = sa.text("lifted_at IS NULL")


def _name_repositories() -> None:
    db = op.get_bind()
    rows = db.execute(sa.text(
        "SELECT DISTINCT source_locator FROM agent_skills WHERE source_digest LIKE 'git:%'")).scalars().all()
    for locator in rows:
        db.execute(sa.text("UPDATE agent_skills SET source_repository = :key WHERE source_digest LIKE 'git:%' "
                           "AND source_locator IS NOT DISTINCT FROM :locator"),
                   {"key": key_or_text(locator or ""), "locator": locator})


def upgrade() -> None:
    op.create_table(
        _BLOCKS,
        sa.Column("id", sa.String(255), primary_key=True, comment="skb-<ULID>"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("value", sa.String(1024), nullable=False,
                  comment="The content hash, or the key of the repository or owner (repository_identity)"),
        sa.Column("bundle_digest", sa.String(71), nullable=True,
                  comment="content_hash: the digest of the version's files (sha256:<hex>), when a version of "
                          "the tenant had this content hash; NULL: the files are not known"),
        sa.Column("reason", sa.Text(), nullable=False, comment="Why: shown with every refusal"),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("lifted_by", sa.String(255), nullable=True),
        sa.Column("lifted_at", sa.DateTime(timezone=True), nullable=True, comment="NULL: the entry is live"),
        sa.Column("lift_reason", sa.Text(), nullable=True),
        sa.CheckConstraint("kind IN ('content_hash','repository')", name="ck_agent_skill_blocks_kind"),
        sa.CheckConstraint(
            "(lifted_at IS NULL) = (lifted_by IS NULL) AND (lifted_at IS NULL) = (lift_reason IS NULL)",
            name="ck_agent_skill_blocks_lifted"),
        sa.CheckConstraint("trim(reason) <> '' AND (lift_reason IS NULL OR trim(lift_reason) <> '')",
                           name="ck_agent_skill_blocks_reason"),
        sa.CheckConstraint(
            "CASE kind WHEN 'content_hash' THEN value ~ '^[0-9a-f]{64}$' "
            "ELSE value = lower(value) AND value ~ '^[^/[:space:]]+(/[^/[:space:]]+)+$' END",
            name="ck_agent_skill_blocks_value"),
        sa.CheckConstraint(
            "bundle_digest IS NULL OR (kind = 'content_hash' AND bundle_digest ~ '^sha256:[0-9a-f]{64}$')",
            name="ck_agent_skill_blocks_bundle_digest"),
    )
    op.create_index("uix_agent_skill_blocks_live", _BLOCKS, ["tenant_id", "kind", "value"], unique=True,
                    postgresql_where=_LIVE)
    op.create_index("ix_agent_skill_blocks_tenant_created", _BLOCKS, ["tenant_id", "created_at"])

    op.add_column("agent_skills", sa.Column(
        "source_repository", sa.String(1024), nullable=True,
        comment="The one key of the repository the lineage was synchronised from (host/owner/repository, "
                "lower case), which the block list compares; NULL for any other. Written from "
                "source_locator. Fixed with the content."))
    _name_repositories()
    op.create_index("ix_agent_skills_tenant_source_repository", "agent_skills", ["tenant_id", "source_repository"],
                    postgresql_where=sa.text("source_repository IS NOT NULL"),
                    postgresql_ops={"source_repository": "text_pattern_ops"})
    op.create_index("ix_agent_skills_tenant_content_hash", "agent_skills", ["tenant_id", "content_hash"])
    op.create_index("ix_agent_skills_tenant_bundle_digest", "agent_skills", ["tenant_id", "bundle_digest"])
    # Lets the deletion of a tenant take its revoked versions away.
    op.execute(sa.text(skill_lifecycle_ddl.LIFECYCLE_FUNCTION))
    for statement in skill_block_list_ddl.INSTALL:
        op.execute(sa.text(statement))

    op.add_column("agent_skill_executions", sa.Column(
        "principal_ref", sa.String(512), nullable=True,
        comment="The caller (run_identity::principal_ref): agent:<id>, api_key:<id>, session:<kind>:<user>. "
                "NULL when the credential names none"))
    op.add_column("agent_skill_executions", sa.Column(
        "root_task_id", sa.String(255), nullable=True, comment="The run the execution belongs to"))
    op.create_index("ix_skill_exec_tenant_content_started", "agent_skill_executions",
                    ["tenant_id", "skill_content_hash", "started_at"])
    op.create_index("ix_agent_skill_activations_tenant_content", "agent_skill_activations",
                    ["tenant_id", "content_hash", "issued_at"])
    op.create_index("ix_proxy_logs_skill_content", "proxy_logs",
                    ["tenant_id", sa.text("(custom_metadata #>> '{skill,content_hash}')"), "timestamp"],
                    postgresql_where=sa.text(
                        "proxy_subtype IN ('skill_load', 'skill_read', 'skill_render', 'skill_distribution')"))


def downgrade() -> None:
    op.drop_index("ix_proxy_logs_skill_content", table_name="proxy_logs")
    op.drop_index("ix_agent_skill_activations_tenant_content", table_name="agent_skill_activations")
    op.drop_index("ix_skill_exec_tenant_content_started", table_name="agent_skill_executions")
    op.drop_column("agent_skill_executions", "root_task_id")
    op.drop_column("agent_skill_executions", "principal_ref")
    for statement in skill_block_list_ddl.UNINSTALL:
        op.execute(sa.text(statement))
    op.drop_index("ix_agent_skills_tenant_bundle_digest", table_name="agent_skills")
    op.drop_index("ix_agent_skills_tenant_content_hash", table_name="agent_skills")
    op.drop_index("ix_agent_skills_tenant_source_repository", table_name="agent_skills")
    op.drop_column("agent_skills", "source_repository")
    op.drop_table(_BLOCKS)
