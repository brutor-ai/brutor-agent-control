# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime hooks: the hook coverage of each run segment.

`hook_run_coverage` holds one row per run segment (the run's own AI System,
and each AI System that joined the run as a hooked delegate): the gateway's
coverage task claims the segment (`status = 'checking'`) and records its
result (`checked`): the run facts, the gaps it found by kind, the hash of
the inputs it read and the algorithm's version. The assurance report reads
it for any period, so a run that was never checked is said, never counted
as clean.

An Enterprise-only table (the runtime hooks feature). No data is migrated.

Revision ID: pde_02_hook_coverage
Revises: pde_01_runtime_hooks_holds
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "pde_02_hook_coverage"
down_revision: Union[str, None] = "pde_01_runtime_hooks_holds"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The gap kinds: one closed list, the same names in the gateway
# (`runtime_hooks::coverage::GAP_KINDS`) and the model (`COVERAGE_GAP_KINDS`).
_GAP_KINDS = (
    "sequence_gap",
    "pre_without_post",
    "post_without_pre",
    "args_mismatch",
    "executed_after_deny",
    "unhooked_run",
    "no_shutdown",
    "unhooked_tool_call",
    "routed_claim_unmatched",
    "undeclared_host_tool",
    "local_verdict_disagreement",
    "delegate_not_hooked",
)
_KINDS_SQL = ",".join(f"'{k}'" for k in _GAP_KINDS)

CK_STATUS = "status IN ('checking','checked')"
CK_MODE = "mode IN ('off','observe','enforce','required')"
CK_RESULT = (
    "(status = 'checking' AND checked_at IS NULL AND facts IS NULL AND gaps IS NULL AND inputs_hash IS NULL) "
    "OR (status = 'checked' AND checked_at IS NOT NULL AND facts IS NOT NULL AND gaps IS NOT NULL "
    "AND inputs_hash IS NOT NULL)"
)
CK_GAPS = f"gaps IS NULL OR (jsonb_typeof(gaps) = 'object' AND gaps - ARRAY[{_KINDS_SQL}] = '{{}}'::jsonb)"
CK_FACTS = "facts IS NULL OR jsonb_typeof(facts) = 'object'"
CK_HASH = "inputs_hash IS NULL OR inputs_hash ~ '^[0-9a-f]{64}$'"
CK_ALGORITHM = "algorithm ~ '^coverage/[1-9][0-9]*$'"


def upgrade() -> None:
    op.create_table(
        "hook_run_coverage",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Coverage record id (ULID)"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Owning tenant"),
        sa.Column(
            "ai_system_id",
            sa.String(length=255),
            nullable=False,
            comment="The AI System of the segment (the run's own, or a hooked delegate's)",
        ),
        sa.Column("root_task_id", sa.String(length=255), nullable=False, comment="The run"),
        sa.Column(
            "mode",
            sa.String(length=16),
            nullable=False,
            comment="The AI System's runtime hook mode when the run was checked",
        ),
        sa.Column("status", sa.String(length=16), nullable=False, comment="checking (claimed by a replica) or checked"),
        sa.Column(
            "run_ended_at",
            sa.DateTime(timezone=True),
            nullable=False,
            comment="When the run ended (the report's period)",
        ),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True, comment="When the check finished"),
        sa.Column(
            "facts",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="The run facts: steps the gateway saw, steps the host reported",
        ),
        sa.Column(
            "gaps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="{kind: count} for each gap kind found; 'not_measured' for a kind that could not be measured",
        ),
        sa.Column(
            "inputs_hash",
            sa.String(length=64),
            nullable=True,
            comment="SHA-256 (hex) of the canonical list of the decision, log and event ids the check read",
        ),
        sa.Column("algorithm", sa.String(length=32), nullable=False, comment="The version of the coverage algorithm"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "root_task_id", "ai_system_id", name="uq_hook_run_coverage_segment"),
        sa.CheckConstraint(CK_STATUS, name="ck_hook_run_coverage_status"),
        sa.CheckConstraint(CK_MODE, name="ck_hook_run_coverage_mode"),
        sa.CheckConstraint(CK_RESULT, name="ck_hook_run_coverage_result"),
        sa.CheckConstraint(CK_GAPS, name="ck_hook_run_coverage_gaps"),
        sa.CheckConstraint(CK_FACTS, name="ck_hook_run_coverage_facts"),
        sa.CheckConstraint(CK_HASH, name="ck_hook_run_coverage_hash"),
        sa.CheckConstraint(CK_ALGORITHM, name="ck_hook_run_coverage_algorithm"),
        comment="Hook coverage of a run, one row per run segment",
    )
    op.create_index(
        "ix_hook_run_coverage_system",
        "hook_run_coverage",
        ["tenant_id", "ai_system_id", "run_ended_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_hook_run_coverage_system", table_name="hook_run_coverage")
    op.drop_table("hook_run_coverage")
