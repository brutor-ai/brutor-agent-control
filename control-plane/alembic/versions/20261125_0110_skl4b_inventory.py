# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill dependency inventory, and why a scan is incomplete.

* `agent_skill_dependency_inventories`: one inventory of one version's exact
  content hash (manifests, counts, completeness, publisher trust).
* `agent_skill_inventory_dependencies`: each dependency of an inventory
  (ecosystem, name, version spec, source kind, pinned, hashed, the lockfile
  that resolves it, scope, file, line), indexed by tenant, ecosystem and name.
* `agent_skill_scan_evidence.incomplete_reasons`: the reason codes of an
  incomplete analysis (the second scanner, SkillSpector, reports them).
* The database's guarantees (`app/database/skill_inventory_ddl.py`): both
  inventory tables fixed once written, the content hash 64 lower-case hex
  characters, reasons only on an incomplete analysis.

No data is migrated: an installation starts from scratch.

Revision ID: skl4b_inventory
Revises: skl4_admission
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_inventory_ddl

revision: str = "skl4b_inventory"
down_revision: Union[str, None] = "skl4_admission"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("agent_skill_scan_evidence", sa.Column(
        "incomplete_reasons", sa.JSON(), nullable=False, server_default=sa.text("'[]'"),
            comment="Why an incomplete analysis is partial: the scanner's reason codes"))

    op.create_table(
        "agent_skill_dependency_inventories",
        sa.Column("id", sa.String(255), primary_key=True, comment='skdi-<ULID>'),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
            comment='The version (skill row) inventoried'),
        sa.Column("content_hash", sa.String(64), nullable=False,
            comment='The content hash of the exact files inventoried'),
        sa.Column("format_version", sa.Integer(), nullable=False,
            comment='The inventory format (inventory.FORMAT_VERSION)'),
        sa.Column("publisher_trust", sa.String(16), nullable=False,
            comment='unsigned or unknown (verified and invalid: signature verification, later)'),
        sa.Column("signature_files", sa.JSON(), nullable=False,
            comment='Paths of signature or attestation material found (not verified)'),
        sa.Column("complete", sa.Boolean(), nullable=False,
            comment='Every manifest parsed and nothing cut: false with an unsupported, refused or partial manifest'),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("manifests", sa.JSON(), nullable=False,
            comment='Each manifest: path, kind, status, error code, dependency_count, flags'),
        sa.Column("dependency_count", sa.Integer(), nullable=False),
        sa.Column("unpinned_count", sa.Integer(), nullable=False),
        sa.Column("unhashed_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("skill_id", "content_hash", "format_version", name="uq_skill_dependency_inventory"),
        sa.CheckConstraint("publisher_trust IN ('verified','unsigned','unknown','invalid')",
                           name="ck_skill_dependency_inventory_trust"),
        sa.CheckConstraint("dependency_count >= 0 AND unpinned_count >= 0 AND unhashed_count >= 0 "
                           "AND unpinned_count <= dependency_count AND unhashed_count <= dependency_count",
                           name="ck_skill_dependency_inventory_counts"),
    )
    op.create_index("ix_skill_dependency_inventory_lookup", "agent_skill_dependency_inventories",
                    ["tenant_id", "skill_id", "content_hash"])

    op.create_table(
        "agent_skill_inventory_dependencies",
        sa.Column("id", sa.String(255), primary_key=True, comment='skdd-<ULID>'),
        sa.Column("inventory_id", sa.String(255),
                  sa.ForeignKey("agent_skill_dependency_inventories.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False, comment="The dependency's place in the inventory's order"),
        sa.Column("ecosystem", sa.String(16), nullable=False),
        sa.Column("name", sa.String(214), nullable=False, comment='Normalised: PEP 503 (pypi), lower case (npm)'),
        sa.Column("version_spec", sa.String(128), nullable=True,
            comment='The declared or locked version (registry sources only; never a URL)'),
        sa.Column("source_kind", sa.String(16), nullable=False),
        sa.Column("pinned", sa.Boolean(), nullable=False,
            comment='Exactly one version, or a VCS reference to a full commit'),
        sa.Column("hashed", sa.Boolean(), nullable=False, comment='A --hash, a lockfile hash or an npm integrity'),
        sa.Column("locked_by", sa.String(1024), nullable=True,
            comment='The lockfile of the same directory that resolves this declaration'),
        sa.Column("effectively_pinned", sa.Boolean(), nullable=False),
        sa.Column("effectively_hashed", sa.Boolean(), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("lockfile", sa.Boolean(), nullable=False, comment='From a lockfile rather than a declaration'),
        sa.Column("source_file", sa.String(1024), nullable=False),
        sa.Column("line", sa.Integer(), nullable=True),
        sa.UniqueConstraint("inventory_id", "position", name="uq_skill_inventory_dependency_position"),
        sa.CheckConstraint("ecosystem IN ('pypi','npm')", name="ck_skill_inventory_dependency_ecosystem"),
        sa.CheckConstraint("scope IN ('runtime','optional','dev','build','peer')",
                           name="ck_skill_inventory_dependency_scope"),
        sa.CheckConstraint("source_kind IN ('registry','vcs','url','path','workspace','alias')",
                           name="ck_skill_inventory_dependency_source_kind"),
        sa.CheckConstraint("source_kind = 'registry' OR version_spec IS NULL",
                           name="ck_skill_inventory_dependency_no_url"),
    )
    op.create_index("ix_skill_inventory_dependency_package", "agent_skill_inventory_dependencies",
                    ["tenant_id", "ecosystem", "name"])

    for statement in skill_inventory_ddl.INSTALL:
        op.execute(statement)


def downgrade() -> None:
    for statement in skill_inventory_ddl.UNINSTALL:
        op.execute(statement)
    op.drop_constraint("ck_skill_scan_evidence_incomplete_reasons", "agent_skill_scan_evidence", type_="check")
    op.drop_index("ix_skill_inventory_dependency_package", table_name="agent_skill_inventory_dependencies")
    op.drop_table("agent_skill_inventory_dependencies")
    op.drop_index("ix_skill_dependency_inventory_lookup", table_name="agent_skill_dependency_inventories")
    op.drop_table("agent_skill_dependency_inventories")
    op.drop_column("agent_skill_scan_evidence", "incomplete_reasons")
