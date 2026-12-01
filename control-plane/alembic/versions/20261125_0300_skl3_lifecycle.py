# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skills lifecycle: revocation, version pins and the active version.

* `skillstatus` gains `REVOKED`; `agent_skills` gains `revoked_at`,
  `revoked_by` and `revocation_reason`, set together by a revocation (two
  CHECKs). A revoked version is refused everywhere by the Core Gateway; it is
  final and kept (`skill_lifecycle_ddl`), and its content is fixed like a
  published version's (`skill_version_lock.FIXED_STATUSES`).
* `resource_group_agent_skills.version_pinned` (and `pinned_skill_name`,
  filled by the database): a group's assignment may pin its version, the one
  the group reaches by the skill's name; one pin per group and name.
* `agent_skill_active_versions`: the tenant's selected version of a name
  (a rollback selects an older published version). No selection: the
  highest published version assigned to the group. The selection and the
  pins replace "the newest created" as the way a name becomes a version.
* The lifecycle triggers (`skill_lifecycle_ddl.INSTALL`) and the version
  lock again (`skill_version_lock.INSTALL`, whose fixed statuses now include
  `REVOKED`).

No data is migrated: an installation starts from scratch. The downgrade
drops what this revision added, `REVOKED` included: the enum type is made
again with the values it had (Postgres removes no enum value), and a database
that holds a revoked version is refused (`_drop_revoked_status`).

Revision ID: skl3_lifecycle
Revises: skl2_manifest_v2
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_lifecycle_ddl, skill_version_lock

revision: str = "skl3_lifecycle"
down_revision: Union[str, None] = "skl2_manifest_v2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # A new enum value is usable only once committed: added on its own.
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE skillstatus ADD VALUE IF NOT EXISTS 'REVOKED'")

    op.add_column("agent_skills", sa.Column(
        "revoked_at", sa.DateTime(timezone=True), nullable=True,
        comment="When this version was revoked (status → REVOKED); NULL unless revoked"))
    op.add_column("agent_skills", sa.Column(
        "revoked_by", sa.String(255), nullable=True, comment="Who revoked this version; NULL unless revoked"))
    op.add_column("agent_skills", sa.Column(
        "revocation_reason", sa.Text(), nullable=True,
        comment="Why this version was revoked (required, shown to operators and on refusals); "
                "NULL unless revoked"))
    op.create_check_constraint(
        "ck_agent_skills_revoked_when", "agent_skills",
        "(status::text = 'REVOKED') = (revoked_at IS NOT NULL)")
    op.create_check_constraint(
        "ck_agent_skills_revocation_stated", "agent_skills",
        "(revoked_at IS NULL) = (revoked_by IS NULL) AND (revoked_at IS NULL) = (revocation_reason IS NULL) "
        "AND (revocation_reason IS NULL OR btrim(revocation_reason) <> '')")

    op.add_column("resource_group_agent_skills", sa.Column(
        "version_pinned", sa.Boolean(), nullable=False, server_default=sa.text("false"),
        comment="This assignment pins its version: the group reaches the skill's name as exactly this version"))
    op.add_column("resource_group_agent_skills", sa.Column(
        "pinned_skill_name", sa.String(255), nullable=True,
        comment="The pinned version's skill name (set by the database); NULL unless version_pinned"))
    op.create_check_constraint(
        "ck_rgas_pinned_name", "resource_group_agent_skills",
        "version_pinned = (pinned_skill_name IS NOT NULL)")
    op.create_index(
        "uix_rgas_one_pin_per_name", "resource_group_agent_skills",
        ["resource_group_id", "pinned_skill_name"], unique=True,
        postgresql_where=sa.text("pinned_skill_name IS NOT NULL"))

    op.create_table(
        "agent_skill_active_versions",
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                  primary_key=True, comment="The tenant"),
        sa.Column("skill_name", sa.String(255), primary_key=True, comment="The skill's name"),
        sa.Column("agent_skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"),
                  nullable=False, comment="The selected version (a published row of that name)"),
        sa.Column("selected_by", sa.String(255), nullable=False, comment="Who selected it"),
        sa.Column("selected_at", sa.DateTime(timezone=True), nullable=False, comment="When it was selected"),
        sa.Column("reason", sa.Text(), nullable=True, comment="Why (for example: rollback from 1.2.0)"),
        comment="The version of a skill name the tenant's groups reach by name when no pin applies",
    )
    op.create_index(
        "ix_agent_skill_active_versions_agent_skill_id", "agent_skill_active_versions", ["agent_skill_id"])

    for statement in skill_version_lock.INSTALL:
        op.execute(statement)
    for statement in skill_lifecycle_ddl.INSTALL:
        op.execute(statement)


def downgrade() -> None:
    for statement in skill_lifecycle_ddl.UNINSTALL:
        op.execute(statement)
    op.drop_index("ix_agent_skill_active_versions_agent_skill_id", table_name="agent_skill_active_versions")
    op.drop_table("agent_skill_active_versions")
    op.drop_index("uix_rgas_one_pin_per_name", table_name="resource_group_agent_skills")
    op.drop_constraint("ck_rgas_pinned_name", "resource_group_agent_skills", type_="check")
    op.drop_column("resource_group_agent_skills", "pinned_skill_name")
    op.drop_column("resource_group_agent_skills", "version_pinned")
    op.drop_constraint("ck_agent_skills_revocation_stated", "agent_skills", type_="check")
    op.drop_constraint("ck_agent_skills_revoked_when", "agent_skills", type_="check")
    op.drop_column("agent_skills", "revocation_reason")
    op.drop_column("agent_skills", "revoked_by")
    op.drop_column("agent_skills", "revoked_at")
    _drop_revoked_status(op.get_bind())


#: `skillstatus` before this revision, in its order.
_STATUSES_BEFORE = ("DRAFT", "VALIDATED", "PUBLISHED", "DEPRECATED", "ARCHIVED")


def _drop_revoked_status(conn) -> None:
    """Make `skillstatus` again without `REVOKED`: rename it, create it with
    the values it had, move every column of it over, drop the old one. The
    CHECKs and indexes that name the type are dropped first and created again
    from their own definitions, which then name the new type. A revoked
    version has no status to go back to: refused."""
    revoked = conn.execute(sa.text("SELECT count(*) FROM agent_skills WHERE status::text = 'REVOKED'")).scalar()
    if revoked:
        raise RuntimeError(f"skl3_lifecycle downgrade refused: {revoked} revoked Agent Skill version(s) "
                           "have no status before this revision")
    checks = conn.execute(sa.text(
        "SELECT c.conrelid::regclass::text, c.conname, pg_get_constraintdef(c.oid) FROM pg_constraint c "
        "WHERE c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%skillstatus%' ORDER BY 1, 2")).all()
    indexes = conn.execute(sa.text(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() "
        "AND indexdef LIKE '%skillstatus%' ORDER BY 1")).all()
    columns = conn.execute(sa.text(
        "SELECT table_name, column_name, column_default FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND udt_name = 'skillstatus' ORDER BY 1, 2")).all()
    for table, name, _definition in checks:
        op.execute(f'ALTER TABLE {table} DROP CONSTRAINT "{name}"')
    for name, _definition in indexes:
        op.execute(f'DROP INDEX "{name}"')
    op.execute("ALTER TYPE skillstatus RENAME TO skillstatus_skl3")
    op.execute("CREATE TYPE skillstatus AS ENUM (" + ", ".join(f"'{v}'" for v in _STATUSES_BEFORE) + ")")
    for table, column, default in columns:
        if default is not None:
            op.execute(f'ALTER TABLE {table} ALTER COLUMN "{column}" DROP DEFAULT')
        op.execute(f'ALTER TABLE {table} ALTER COLUMN "{column}" TYPE skillstatus USING "{column}"::text::skillstatus')
        if default is not None:
            op.execute(f'ALTER TABLE {table} ALTER COLUMN "{column}" SET DEFAULT '
                       + default.replace("skillstatus_skl3", "skillstatus"))
    op.execute("DROP TYPE skillstatus_skl3")
    for _name, definition in indexes:
        op.execute(definition)
    for table, name, definition in checks:
        op.execute(f'ALTER TABLE {table} ADD CONSTRAINT "{name}" {definition}')
