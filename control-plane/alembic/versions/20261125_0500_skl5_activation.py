# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Agent Skills: the trusted activation context and skill-scoped policy (BEH-01, BEH-02).

* `agent_skill_activations` (new): the durable copy of every activation the
  gateway issues (the gateway decides liveness on its shared store, never
  here): the run, the principal, the bound skill row (id, version, content
  hash), the parent, the depth, the delivery, the lifetime and why it closed.
* `resource_groups.skill_activation` (`optional` | `required`, default
  `optional`; `required` only with `run_continuity = 'required'`) and
  `resource_groups.skill_activation_ttl_secs` (60..86400, default 1800).
* `argument_policies.during_skill`: a skill name or glob; set, the policy
  applies only while an activation of a skill it names scopes the call.
* `run_event_facts.activation_ids`: the activations that scoped a step when it
  was decided, so a skill-scoped policy's per-activation count reads back
  after a restart.
* The run-policy kind `confines` (an allow-list that applies while a skill is
  active): in `run_policies`, `run_policy_decisions` and the sealed form of
  `proxy_logs.run_policy_decisions`.

Revision ID: skl5_activation
Revises: skl4c_scan_queue
Create Date: 2026-11-25
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "skl5_activation"
down_revision: Union[str, None] = "skl4c_scan_queue"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

KINDS_BEFORE = ("requires", "forbids_after", "at_most", "sum_at_most", "exclusive", "once_per", "consumes")
KINDS_AFTER = KINDS_BEFORE + ("confines",)

ORIGINS = ("mcp_load", "mcp_skill_entry", "rest", "a2a")
CLOSE_REASONS = ("closed", "run_ended", "expired", "cascade")


def _in(column: str, values) -> str:
    return f"{column} IN (" + ",".join(f"'{v}'" for v in values) + ")"


def _decisions_check(kinds) -> str:
    """The sealed form of `proxy_logs.run_policy_decisions` over `kinds`:
    the model's (`app/database/models/proxy_log.py`, which holds every kind
    of this revision), its kind clause rewritten for `kinds`."""
    from app.database.models import proxy_log

    def clause(values) -> str:
        return proxy_log._one_of("@.kind", values)

    check = proxy_log.RUN_POLICY_DECISIONS_CHECK
    current = clause(proxy_log.RUN_POLICY_KINDS)
    assert check.count(current) == 1, "the sealed form names its kinds once"
    return check.replace(current, clause(kinds))


def _kinds(kinds) -> None:
    for table, name in (
        ("run_policies", "ck_run_policies_kind"),
        ("run_policy_decisions", "ck_run_policy_decisions_kind"),
    ):
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, _in("kind", kinds))
    op.drop_constraint("ck_proxy_logs_run_policy_decisions_sealed_form", "proxy_logs", type_="check")
    op.create_check_constraint(
        "ck_proxy_logs_run_policy_decisions_sealed_form", "proxy_logs", _decisions_check(kinds)
    )


def upgrade() -> None:
    op.create_table(
        "agent_skill_activations",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("tenant_id", sa.String(255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("root_task_id", sa.String(255), nullable=False, comment="The run the activation is bound to"),
        sa.Column("principal_ref", sa.String(512), nullable=False, comment="The loader (run_identity::principal_ref)"),
        sa.Column("group_id", sa.String(255), nullable=True, comment="The AI System of the load"),
        sa.Column(
            "skill_id", sa.String(255), sa.ForeignKey("agent_skills.id", ondelete="SET NULL"), nullable=True,
            comment="The skill row the activation binds; NULL once the row is deleted",
        ),
        sa.Column("skill_name", sa.String(64), nullable=False),
        sa.Column("skill_version", sa.String(50), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=True, comment="The bound version's content hash (manifest v2)"),
        sa.Column(
            "parent_id", sa.String(32), sa.ForeignKey("agent_skill_activations.id", ondelete="SET NULL"),
            nullable=True, comment="The activation this one was loaded under",
        ),
        sa.Column("depth", sa.Integer, nullable=False),
        sa.Column("origin", sa.String(24), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("close_reason", sa.String(16), nullable=True),
        sa.Column(
            "revoked_seen_at", sa.DateTime(timezone=True), nullable=True,
            comment="When a revocation of its skill was first seen stopping its run",
        ),
        sa.CheckConstraint(_in("origin", ORIGINS), name="ck_agent_skill_activations_origin"),
        sa.CheckConstraint(
            "close_reason IS NULL OR " + _in("close_reason", CLOSE_REASONS),
            name="ck_agent_skill_activations_close_reason",
        ),
        sa.CheckConstraint("depth BETWEEN 1 AND 8", name="ck_agent_skill_activations_depth"),
        sa.CheckConstraint("(closed_at IS NULL) = (close_reason IS NULL)", name="ck_agent_skill_activations_closed"),
    )
    op.create_index(
        "ix_agent_skill_activations_tenant_run", "agent_skill_activations", ["tenant_id", "root_task_id"]
    )
    op.create_index("ix_agent_skill_activations_tenant_skill", "agent_skill_activations", ["tenant_id", "skill_id"])

    op.add_column(
        "resource_groups",
        sa.Column(
            "skill_activation", sa.String(16), nullable=False, server_default="optional",
            comment="Skill activation handle: optional or required (required needs run_continuity required)",
        ),
    )
    op.add_column(
        "resource_groups",
        sa.Column(
            "skill_activation_ttl_secs", sa.Integer, nullable=False, server_default=sa.text("1800"),
            comment="Sliding lifetime of a skill activation in seconds (60..86400; capped at a day from issue)",
        ),
    )
    op.create_check_constraint(
        "ck_resource_groups_skill_activation", "resource_groups", "skill_activation IN ('optional','required')"
    )
    op.create_check_constraint(
        "ck_resource_groups_skill_activation_ttl_secs", "resource_groups",
        "skill_activation_ttl_secs BETWEEN 60 AND 86400",
    )
    op.create_check_constraint(
        "ck_resource_groups_skill_activation_needs_continuity", "resource_groups",
        "skill_activation <> 'required' OR run_continuity = 'required'",
    )

    op.add_column("argument_policies", sa.Column("during_skill", sa.String(255), nullable=True))
    op.create_check_constraint(
        "ck_argument_policies_during_skill", "argument_policies",
        "during_skill IS NULL OR during_skill ~ '^[a-z0-9*?-]{1,128}$'",
    )

    op.add_column(
        "run_event_facts",
        sa.Column(
            "activation_ids", postgresql.ARRAY(sa.Text), nullable=False,
            server_default=sa.text("'{}'::text[]"),
            comment="The skill activations that scoped the step when it was decided: what a skill-scoped policy counts per activation",
        ),
    )

    _kinds(KINDS_AFTER)


def downgrade() -> None:
    op.execute("DELETE FROM run_policies WHERE kind = 'confines'")
    op.execute("DELETE FROM run_policy_decisions WHERE kind = 'confines'")
    _kinds(KINDS_BEFORE)
    op.drop_column("run_event_facts", "activation_ids")
    op.drop_constraint("ck_argument_policies_during_skill", "argument_policies", type_="check")
    op.drop_column("argument_policies", "during_skill")
    op.drop_constraint("ck_resource_groups_skill_activation_needs_continuity", "resource_groups", type_="check")
    op.drop_constraint("ck_resource_groups_skill_activation_ttl_secs", "resource_groups", type_="check")
    op.drop_constraint("ck_resource_groups_skill_activation", "resource_groups", type_="check")
    op.drop_column("resource_groups", "skill_activation_ttl_secs")
    op.drop_column("resource_groups", "skill_activation")
    op.drop_index("ix_agent_skill_activations_tenant_skill", table_name="agent_skill_activations")
    op.drop_index("ix_agent_skill_activations_tenant_run", table_name="agent_skill_activations")
    op.drop_table("agent_skill_activations")
