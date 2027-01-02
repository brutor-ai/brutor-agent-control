# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Skill security: exceptions to the content check, and published versions
that are scanned again.

* `agent_skill_admission_exceptions`: two more kinds, `commands_on_load` and
  `preapproved_shells`, for what Brutor's content check found. They name the
  check (`brutor-content-check`) and it has no other kind.
* `agent_skill_rescan_results`: what each evidence row of a published version
  meant for it, once per row, fixed once written
  (`app/database/skill_rescan_ddl.py`). Its links have the tenant in them
  (`app/database/tenant_links.py`), so the evidence gets the unique
  constraint that needs.

No data is migrated: an installation starts from scratch.

Revision ID: sks1_skill_security
Revises: frg1_forgotten_passwords
Create Date: 2026-12-29
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.database import skill_rescan_ddl

revision: str = "sks1_skill_security"
down_revision: Union[str, None] = "frg1_forgotten_passwords"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_EXCEPTIONS = "agent_skill_admission_exceptions"
_KIND = "ck_skill_admission_exception_kind"
_SUBJECT = "ck_skill_admission_exception_subject"
_SCANNER = "The scanner, or brutor-content-check for the content check"
_RESULTS = "agent_skill_rescan_results"
_EVIDENCE = "agent_skill_scan_evidence"
_PINS = ("The scanner versions pinned when decided", "The scanner versions and the content check's version when decided")


def upgrade() -> None:
    op.drop_constraint(_KIND, _EXCEPTIONS, type_="check")
    op.create_check_constraint(
        _KIND, _EXCEPTIONS, "kind IN ('findings','scanner_failure','commands_on_load','preapproved_shells')")
    op.create_check_constraint(
        _SUBJECT, _EXCEPTIONS,
        "(scanner_id = 'brutor-content-check') = (kind IN ('commands_on_load','preapproved_shells'))")
    op.alter_column(_EXCEPTIONS, "scanner_id", existing_type=sa.String(64), existing_nullable=False, comment=_SCANNER)
    op.alter_column("agent_skill_distribution_clearances", "scanner_versions", existing_type=sa.JSON(),
                    existing_nullable=False, comment=_PINS[1], existing_comment=_PINS[0])

    op.create_unique_constraint(f"uq_{_EVIDENCE}_tenant_row", _EVIDENCE, ["tenant_id", "id"])
    op.create_table(
        _RESULTS,
        sa.Column("id", sa.String(255), primary_key=True, comment="skrr-<ULID>"),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("skill_id", sa.String(255), nullable=False, comment="The version (skill row) judged"),
        sa.Column("evidence_id", sa.String(255), nullable=False, comment="The evidence judged: once"),
        sa.Column("content_hash", sa.String(64), nullable=False, comment="The evidence's content hash"),
        sa.Column("scanner_id", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False, comment="The admission policy it was judged under"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id", "skill_id"], ["agent_skills.tenant_id", "agent_skills.id"],
                                name=f"{_RESULTS}_skill_id_fkey", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id", "evidence_id"], [f"{_EVIDENCE}.tenant_id", f"{_EVIDENCE}.id"],
                                name=f"{_RESULTS}_evidence_id_fkey", ondelete="CASCADE"),
        sa.UniqueConstraint("evidence_id", name="uq_skill_rescan_result_evidence"),
        sa.CheckConstraint("outcome IN ('passed','findings','failed','not_required','superseded')",
                           name="ck_skill_rescan_result_outcome"),
        sa.CheckConstraint("action IN ('none','alerted','switched_off')", name="ck_skill_rescan_result_action"),
        sa.CheckConstraint("action <> 'switched_off' OR outcome = 'findings'",
                           name="ck_skill_rescan_result_switched_off"),
    )
    op.create_index("ix_skill_rescan_result_lookup", _RESULTS,
                    ["tenant_id", "skill_id", "content_hash", "scanner_id"])
    for statement in skill_rescan_ddl.INSTALL:
        op.execute(sa.text(statement))


def downgrade() -> None:
    for statement in skill_rescan_ddl.UNINSTALL:
        op.execute(sa.text(statement))
    op.drop_table(_RESULTS)
    op.drop_constraint(f"uq_{_EVIDENCE}_tenant_row", _EVIDENCE, type_="unique")
    op.alter_column("agent_skill_distribution_clearances", "scanner_versions", existing_type=sa.JSON(),
                    existing_nullable=False, comment=_PINS[0], existing_comment=_PINS[1])
    op.alter_column(_EXCEPTIONS, "scanner_id", existing_type=sa.String(64), existing_nullable=False, comment=None,
                    existing_comment=_SCANNER)
    # The kinds the release before does not know.
    op.execute(sa.text(f"DELETE FROM {_EXCEPTIONS} WHERE scanner_id = 'brutor-content-check'"))
    op.drop_constraint(_SUBJECT, _EXCEPTIONS, type_="check")
    op.drop_constraint(_KIND, _EXCEPTIONS, type_="check")
    op.create_check_constraint(_KIND, _EXCEPTIONS, "kind IN ('findings','scanner_failure')")
