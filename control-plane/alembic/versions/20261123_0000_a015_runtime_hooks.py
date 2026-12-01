# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime hooks: an AI System's hook settings, the decisions on in-process actions, the host values.

* `ai_system_runtime_hooks`: one row per AI System (unique on the tenant and
  the group): the runtime hook mode (`off`, `observe`, `enforce`,
  `required`), the host tools the system declares and its coverage policy.
  An Enterprise-only table: no Community module writes it.
* `hook_decisions`: one row per decision on an in-process agent action,
  unique on the principal's session and the step's sequence number, so a
  repeated evaluation finds the decision already made. An Enterprise-only
  table. `proxy_log_id` names the evidence row without a foreign key: the
  two are kept for different periods.
* The shared vocabulary: `agent_grants.action_type` gains a CHECK
  (`ck_agent_grants_action_type`) that admits `host_tool` beside the four
  Community action types, and `ck_argument_policies_surface` is recreated
  with `host_tool_input`. Only the runtime hooks feature writes either
  value; every Community validator refuses them, and a Community start
  refuses a database that holds one.

No data is migrated: both tables start empty, and every existing grant and
argument policy already holds a value the new CHECKs admit.

Revision ID: a015_runtime_hooks
Revises: a014_run_continuity
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a015_runtime_hooks"
down_revision: Union[str, None] = "a014_run_continuity"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_ACTION_TYPE_CHECK = "action_type IN ('llm_call','mcp_tool','a2a_call','skill_exec','host_tool')"
_SURFACE_CHECK = "surface IN ('llm_output_tool_calls','mcp_input','skill_input','host_tool_input')"
_SURFACE_CHECK_BEFORE = "surface IN ('llm_output_tool_calls','mcp_input','skill_input')"
_POINTS = (
    "'agent_startup','input','pre_model_call','post_model_call',"
    "'pre_tool_call','post_tool_call','output','agent_shutdown'"
)


def upgrade() -> None:
    op.create_table(
        "ai_system_runtime_hooks",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Runtime hook settings id"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Owning tenant"),
        sa.Column(
            "group_id",
            sa.String(length=255),
            nullable=False,
            comment="The AI System (resource group) these settings are for",
        ),
        sa.Column(
            "mode",
            sa.String(length=16),
            nullable=False,
            server_default="off",
            comment="Runtime hook mode: off, observe, enforce, required",
        ),
        sa.Column(
            "declared_host_tools",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="The host tools the AI System declares: [{name, read_only?, destructive?, open_world?}]",
        ),
        sa.Column(
            "coverage_policy",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="What the AI System requires of the hook coverage its agents report",
        ),
        sa.Column(
            "created_by",
            sa.String(length=255),
            nullable=True,
            comment=(
                "Admin who created this resource. System-set on insert from "
                "the acting request; never accepted from a request body."
            ),
        ),
        sa.Column(
            "updated_by",
            sa.String(length=255),
            nullable=True,
            comment=(
                "Admin who last modified this resource. System-set on update; "
                "never accepted from a request body."
            ),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["group_id"], ["resource_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "group_id", name="uq_ai_system_runtime_hooks_group"),
        sa.CheckConstraint(
            "mode IN ('off','observe','enforce','required')", name="ck_ai_system_runtime_hooks_mode"
        ),
        sa.CheckConstraint(
            "declared_host_tools IS NULL OR jsonb_typeof(declared_host_tools) = 'array'",
            name="ck_ai_system_runtime_hooks_tools",
        ),
        sa.CheckConstraint(
            "coverage_policy IS NULL OR jsonb_typeof(coverage_policy) = 'object'",
            name="ck_ai_system_runtime_hooks_coverage",
        ),
        comment="An AI System's runtime hook settings: its mode, declared host tools and coverage policy",
    )

    op.create_table(
        "hook_decisions",
        sa.Column("id", sa.String(length=64), nullable=False, comment="Decision id (ULID)"),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Owning tenant"),
        sa.Column(
            "principal_ref",
            sa.String(length=512),
            nullable=False,
            comment="The principal the action was evaluated for",
        ),
        sa.Column(
            "session_id",
            sa.String(length=255),
            nullable=False,
            comment="The host's session id",
        ),
        sa.Column(
            "sequence",
            sa.BigInteger(),
            nullable=False,
            comment="The step's sequence number in the host's session",
        ),
        sa.Column(
            "request_hash",
            sa.String(length=64),
            nullable=False,
            comment="SHA-256 (hex) of the canonical request",
        ),
        sa.Column(
            "root_task_id",
            sa.String(length=255),
            nullable=True,
            comment="The run; NULL for a refused evaluation that resolved none",
        ),
        sa.Column("point", sa.String(length=32), nullable=False, comment="The hook point of the action"),
        sa.Column(
            "verdict",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            comment="The decision returned to the host",
        ),
        sa.Column(
            "args_hash",
            sa.String(length=64),
            nullable=True,
            comment="SHA-256 (hex) of the action's arguments",
        ),
        sa.Column(
            "proxy_log_id",
            sa.String(length=255),
            nullable=True,
            comment="The evidence row (proxy_logs.id); no foreign key, the two are kept for different periods",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "principal_ref", "session_id", "sequence", name="uq_hook_decisions_key"
        ),
        sa.CheckConstraint("sequence >= 0", name="ck_hook_decisions_sequence"),
        sa.CheckConstraint(f"point IN ({_POINTS})", name="ck_hook_decisions_point"),
        sa.CheckConstraint(
            "request_hash ~ '^[0-9a-f]{64}$' AND (args_hash IS NULL OR args_hash ~ '^[0-9a-f]{64}$')",
            name="ck_hook_decisions_hashes",
        ),
        comment="Decisions on in-process agent actions, one per step of a host's session",
    )
    op.create_index("ix_hook_decisions_run", "hook_decisions", ["tenant_id", "root_task_id", "created_at"])

    op.create_check_constraint("ck_agent_grants_action_type", "agent_grants", _ACTION_TYPE_CHECK)
    op.drop_constraint("ck_argument_policies_surface", "argument_policies", type_="check")
    op.create_check_constraint("ck_argument_policies_surface", "argument_policies", _SURFACE_CHECK)


def downgrade() -> None:
    op.drop_constraint("ck_argument_policies_surface", "argument_policies", type_="check")
    op.create_check_constraint("ck_argument_policies_surface", "argument_policies", _SURFACE_CHECK_BEFORE)
    op.drop_constraint("ck_agent_grants_action_type", "agent_grants", type_="check")

    op.drop_index("ix_hook_decisions_run", table_name="hook_decisions")
    op.drop_table("hook_decisions")
    op.drop_table("ai_system_runtime_hooks")
