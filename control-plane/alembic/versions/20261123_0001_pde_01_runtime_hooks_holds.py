# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Runtime hooks: an AI System's own evaluation rate, and the holds of critical decisions.

* `ai_system_runtime_hooks.evaluations_per_minute`: how many contexts one
  principal may send to the Decision API in a minute for this AI System
  (1 to 1,000,000); NULL is the gateway's own rate.
* `ai_system_runtime_hooks.hold_principal_on_critical`: a critical host
  misbehaviour (a tool run after it was refused, or with other arguments
  than the ones allowed) holds the principal. On by default.
* `hook_decisions.warnings`: the warning codes of the decision, one list,
  the same names as the gateway's (a CHECK holds them).
* `hook_decisions.critical`: the decision found a critical misbehaviour.
* `hook_decisions.principal_held`: the principal this decision held
  (`{principal_ref, held_at, restored_at, restored_by, reason}`), with a
  partial index of the holds in force.
* `hook_decisions.content_hash`: the host's own hash of a tool call's
  content (`tool_call.content_hash`, `sha256:<hex>`), as its context stated
  it, beside the gateway's `args_hash`; a report that ran the call is
  compared with both.

No data is migrated: existing rows take the defaults.

Revision ID: pde_01_runtime_hooks_holds
Revises: a020_run_history
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "pde_01_runtime_hooks_holds"
down_revision: Union[str, None] = "a020_run_history"
branch_labels: Union[str, Sequence[str], None] = None
# The columns are on the runtime-hooks tables.
depends_on: Union[str, Sequence[str], None] = None

# The warnings a decision can carry: one list, the same names in the gateway
# (`runtime_hooks::verdict::WARNINGS`) and the model (`HOOK_WARNINGS`).
_WARNINGS = (
    "observe_only",
    "would_deny",
    "undeclared_host_tool",
    "implementation_mismatch",
    "pre_tool_call_missing",
    "executed_after_deny",
    "args_mismatch",
    "policy_audit",
    "policy_warn",
    "acs_escalation_plain_deny",
    "acs_evaluate_only_deny",
    "guardrail_redacted",
)
_WARNINGS_JSON = "[" + ",".join(f'"{w}"' for w in _WARNINGS) + "]"

# The host's content hash, as the Agent Hooks context schema spells it.
CK_CONTENT_HASH = "content_hash IS NULL OR content_hash ~ '^sha256:[0-9a-f]{64}$'"


def upgrade() -> None:
    op.add_column(
        "ai_system_runtime_hooks",
        sa.Column(
            "evaluations_per_minute",
            sa.Integer(),
            nullable=True,
            comment="The Decision API's evaluations per principal and minute for this AI System; NULL: the gateway's default",
        ),
    )
    op.add_column(
        "ai_system_runtime_hooks",
        sa.Column(
            "hold_principal_on_critical",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
            comment="A critical host misbehaviour (a tool run after a deny, other arguments than allowed) holds the principal",
        ),
    )
    op.create_check_constraint(
        "ck_ai_system_runtime_hooks_rate",
        "ai_system_runtime_hooks",
        "evaluations_per_minute IS NULL OR evaluations_per_minute BETWEEN 1 AND 1000000",
    )
    op.add_column(
        "hook_decisions",
        sa.Column(
            "warnings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
            comment="The warning codes of the decision",
        ),
    )
    op.add_column(
        "hook_decisions",
        sa.Column(
            "critical",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
            comment="The decision found a critical host misbehaviour",
        ),
    )
    op.add_column(
        "hook_decisions",
        sa.Column(
            "principal_held",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment="The principal this decision held: {principal_ref, held_at, restored_at, restored_by, reason}",
        ),
    )
    op.add_column(
        "hook_decisions",
        sa.Column(
            "content_hash",
            sa.String(71),
            nullable=True,
            comment="The host's own hash of the tool call's content (sha256:<hex>), as its context stated it",
        ),
    )
    op.create_check_constraint("ck_hook_decisions_content_hash", "hook_decisions", CK_CONTENT_HASH)
    op.create_check_constraint(
        "ck_hook_decisions_warnings",
        "hook_decisions",
        f"jsonb_typeof(warnings) = 'array' AND warnings <@ '{_WARNINGS_JSON}'::jsonb",
    )
    op.create_check_constraint(
        "ck_hook_decisions_principal_held",
        "hook_decisions",
        "principal_held IS NULL OR (jsonb_typeof(principal_held) = 'object' "
        "AND principal_held ? 'principal_ref' AND principal_held ? 'held_at')",
    )
    # The principals held now: what the Decision API asks before it decides.
    op.create_index(
        "ix_hook_decisions_held",
        "hook_decisions",
        ["tenant_id", "principal_ref"],
        postgresql_where=sa.text("principal_held IS NOT NULL AND principal_held->>'restored_at' IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_hook_decisions_held", table_name="hook_decisions")
    op.drop_constraint("ck_hook_decisions_principal_held", "hook_decisions", type_="check")
    op.drop_constraint("ck_hook_decisions_warnings", "hook_decisions", type_="check")
    op.drop_constraint("ck_hook_decisions_content_hash", "hook_decisions", type_="check")
    op.drop_column("hook_decisions", "content_hash")
    op.drop_column("hook_decisions", "principal_held")
    op.drop_column("hook_decisions", "critical")
    op.drop_column("hook_decisions", "warnings")
    op.drop_constraint("ck_ai_system_runtime_hooks_rate", "ai_system_runtime_hooks", type_="check")
    op.drop_column("ai_system_runtime_hooks", "hold_principal_on_critical")
    op.drop_column("ai_system_runtime_hooks", "evaluations_per_minute")
