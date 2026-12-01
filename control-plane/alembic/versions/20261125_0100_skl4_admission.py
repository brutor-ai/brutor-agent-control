# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skill admission: scan evidence, the admission policy, exceptions, and
each version's origin and authors.

* `agent_skills.origin_type` (manual, zip, git, new_version: how the version
  was made; mcp reserved and refused)
  and `agent_skills.content_authors` (every principal who wrote it).
* `agent_skill_scan_evidence`: one scan of one version by one scanner, bound
  to the exact content hash, the scanner's id, version and rules digest, with
  normalised, redacted findings. Append-only.
* `agent_skill_admission_policies`: each version of a tenant's admission
  policy. Append-only.
* `agent_skill_admission_exceptions`: a waiver of one scanner requirement for
  one content hash, with a reason and an expiry; only ever revoked.
* The database's guarantees (`app/database/skill_admission_ddl.py`): the
  append-only and revoke-only triggers, an imported version never becoming
  `manual`, every digest 64 lower-case hex characters.

No data is migrated: an installation starts from scratch.

Revision ID: skl4_admission
Revises: skl3_lifecycle

Chain (skills wave): a028_model_comment_sync -> skl1_conformance ->
skl2b_evidence -> skl2_manifest_v2 -> skl3_lifecycle -> skl4_admission ->
skl4b_inventory -> skl4c_scan_queue.
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_admission_ddl

revision: str = "skl4_admission"
down_revision: Union[str, None] = "skl3_lifecycle"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("agent_skills", sa.Column(
        "origin_type", sa.String(16), nullable=False, server_default="manual",
            comment='manual, zip, git or new_version (mcp reserved)'))
    op.create_check_constraint("ck_agent_skills_origin_type", "agent_skills",
                               "origin_type IN ('manual', 'zip', 'git', 'new_version')")
    op.add_column("agent_skills", sa.Column(
        "content_authors", sa.JSON(), nullable=False, server_default=sa.text("'[]'"),
        comment="Who wrote the version's content (sorted names); a publisher under separation of duties is none of them"))

    op.create_table(
        "agent_skill_scan_evidence",
        sa.Column("id", sa.String(255), primary_key=True, comment="scan-<ULID>: also the scan token's nonce"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False,
            comment='The version (skill row) scanned'),
        sa.Column("content_hash", sa.String(64), nullable=False,
            comment='The content hash of the exact bytes scanned (agent_skills.content_hash when the scan ran, verified by the skill runner)'),
        sa.Column("scanner_id", sa.String(64), nullable=False),
        sa.Column("scanner_version", sa.String(64), nullable=True,
            comment='As the runner reported it; NULL when no analysis ran'),
        sa.Column("rules_digest", sa.String(64), nullable=True,
            comment="SHA-256 of the scanner's installed code and rules and its arguments"),
        sa.Column("policy_fingerprint", sa.String(64), nullable=True,
            comment="The scanner's own scan-policy digest, when it reports one"),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error_code", sa.String(64), nullable=True, comment='Why there is no analysis: a code, never text'),
        sa.Column("max_severity", sa.String(16), nullable=True),
        sa.Column("findings_count", sa.Integer(), nullable=False),
        sa.Column("findings", sa.JSON(), nullable=False,
            comment='Normalised findings: rule_id, category, severity, analyzer, file_path, line'),
        sa.Column("findings_truncated", sa.Boolean(), nullable=False),
        sa.Column("analyzers", sa.JSON(), nullable=False),
        sa.Column("trigger", sa.String(16), nullable=False),
        sa.Column("requested_by", sa.String(255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.CheckConstraint("status IN ('clean','findings','error','timeout','not_run','incomplete')",
                           name="ck_skill_scan_evidence_status"),
        sa.CheckConstraint("max_severity IS NULL OR max_severity IN ('info','low','medium','high','critical')",
                           name="ck_skill_scan_evidence_severity"),
        sa.CheckConstraint("findings_count >= 0", name="ck_skill_scan_evidence_findings_count"),
        sa.CheckConstraint("status NOT IN ('clean','findings','incomplete') OR "
                           "(scanner_version IS NOT NULL AND rules_digest IS NOT NULL)",
                           name="ck_skill_scan_evidence_analysis_identified"),
        sa.CheckConstraint("status <> 'clean' OR findings_count = 0", name="ck_skill_scan_evidence_clean_has_none"),
        sa.CheckConstraint("status <> 'findings' OR findings_count > 0",
                           name="ck_skill_scan_evidence_findings_has_some"),
    )
    op.create_index("ix_skill_scan_evidence_lookup", "agent_skill_scan_evidence",
                    ["tenant_id", "skill_id", "content_hash", "scanner_id", "completed_at"])

    op.create_table(
        "agent_skill_admission_policies",
        sa.Column("id", sa.String(255), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("policy", sa.JSON(), nullable=False, comment='The policy (AdmissionPolicy), validated'),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("tenant_id", "version", name="uq_skill_admission_policy_version"),
        sa.CheckConstraint("version >= 1", name="ck_skill_admission_policy_version"),
    )

    op.create_table(
        "agent_skill_admission_exceptions",
        sa.Column("id", sa.String(255), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="CASCADE"), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False, comment='Waives only for exactly this content'),
        sa.Column("scanner_id", sa.String(64), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.String(255), nullable=True),
        sa.Column("revoke_reason", sa.Text(), nullable=True),
        sa.CheckConstraint("kind IN ('findings','scanner_failure')", name="ck_skill_admission_exception_kind"),
        sa.CheckConstraint("expires_at > created_at", name="ck_skill_admission_exception_expiry"),
        sa.CheckConstraint("length(trim(reason)) > 0", name="ck_skill_admission_exception_reason"),
    )
    op.create_index("ix_skill_admission_exception_lookup", "agent_skill_admission_exceptions",
                    ["tenant_id", "skill_id", "content_hash", "scanner_id"])

    for statement in skill_admission_ddl.INSTALL:
        op.execute(statement)


def downgrade() -> None:
    for statement in skill_admission_ddl.UNINSTALL:
        op.execute(statement)
    op.drop_index("ix_skill_admission_exception_lookup", table_name="agent_skill_admission_exceptions")
    op.drop_table("agent_skill_admission_exceptions")
    op.drop_table("agent_skill_admission_policies")
    op.drop_index("ix_skill_scan_evidence_lookup", table_name="agent_skill_scan_evidence")
    op.drop_table("agent_skill_scan_evidence")
    op.drop_column("agent_skills", "content_authors")
    op.drop_constraint("ck_agent_skills_origin_type", "agent_skills", type_="check")
    op.drop_column("agent_skills", "origin_type")
