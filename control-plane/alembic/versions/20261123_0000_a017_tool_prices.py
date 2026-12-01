# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Declared tool prices: price tables, the price of each call, run tool spend, the daily cost roll-up.

* `mcp_servers.tool_pricing`, `agent_skills.pricing`,
  `agent_cards.task_pricing` (JSONB, NULL or an object; the shape is the
  control plane's normaliser's): what a tool call, resource read or prompt
  get on a server, a skill invocation and an A2A task at a card cost.
* `currency_rates`: the exchange rates a tenant sets for prices declared in
  a currency other than US dollars (US dollars per unit, from an instant on),
  every rate kept; the control plane converts declared amounts at save.
* `proxy_logs.tool_cost_usd`, `tool_unpriced`, `tool_charge_waived`,
  `priced_kind`: the declared price of a dispatched priced call, the mark of
  a dispatched unpriced one, the mark of a dispatched priced call its price
  entry did not charge (it charges on success and the answer was an error),
  and its price kind; `tool_list_currency`, `tool_list_price`,
  `tool_fx_rate`: the list price behind a priced or waived call (the
  declared currency and amount, the rate it was converted at). Seven CHECKs
  keep them coherent. Metering, outside the audit chain.
  `ix_proxy_logs_cost_day` replaces `ix_upl_tenant_timestamp` (same key,
  with the cost columns included).
* `ai_system_runs` and `ai_system_run_segments`: `tool_cost_usd` (included in
  the run's and the segment's cost), `unpriced_tool_call_count`,
  `unpriced_by_kind`.
* `cost_rollup_daily`, `cost_rollup_pruned_daily` and `cost_rollup_days`: the
  governed cost per tenant, UTC day and grain (with the list price behind a
  declared price), rolled up from the audit log; the part of a day whose
  audit rows retention deleted, in the same grain; and the days closed (with
  what retention pruned of each), so a partly pruned day is never aggregated
  again from what is left and a row that appears behind its close is folded
  in exactly.
* `agent_skills.metadata`: its column comment no longer lists the retired
  `cost_estimate_usd` extension (never charged; the declared `pricing` replaces it).
* `tenants.max_price_per_call_micros`: the tenant's maximum price per call
  (default 1000 US dollars), within the installation's ceiling.
* `batch_jobs.reserved_cost_micros` and `settled_cost_micros`: what a batch
  reserved against its budgets before submission and what has settled.

No data is migrated: no table has a price, no row a declared price, no
tenant a rate.

Revision ID: a017_tool_prices
Revises: a016_approval_reminders
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a017_tool_prices"
down_revision: Union[str, None] = "a016_approval_reminders"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PRICE_KINDS = "'tool', 'resource', 'prompt', 'skill', 'a2a_task'"
_COST_KINDS = "'model', " + _PRICE_KINDS

_SKILL_METADATA_COMMENT_BEFORE = """Spec's metadata field — arbitrary key-value. Gateway extensions:
        {
            "required_mcp_servers": ["sc-01J...", "sc-01J..."],
            "required_llm_models": ["llm-01J...", "rg-01J..."],
            "oauth_scopes_required": ["read:data", "write:reports"],
            "rate_limit_tier": "standard",
            "approval_required": false,
            "cost_estimate_usd": 0.05,
            "tags": ["finance", "reporting", "sql"],
            "icon_name": "BarChart3",
            "category": "data-analysis"
        }"""
_SKILL_METADATA_COMMENT = """Spec's metadata field — arbitrary key-value. Gateway extensions:
        {
            "required_mcp_servers": ["sc-01J...", "sc-01J..."],
            "required_llm_models": ["llm-01J...", "rg-01J..."],
            "oauth_scopes_required": ["read:data", "write:reports"],
            "rate_limit_tier": "standard",
            "approval_required": false,
            "tags": ["finance", "reporting", "sql"],
            "icon_name": "BarChart3",
            "category": "data-analysis"
        }"""

_RUN_TOTAL_COMMENT_BEFORE = "Cost per completed run lives here — the CFO-facing number"
_RUN_TOTAL_COMMENT = (
    "Cost per completed run lives here — the CFO-facing number: model plus declared tool spend"
)


def _price_table(table: str, column: str, comment: str) -> None:
    op.add_column(
        table,
        sa.Column(column, postgresql.JSONB(none_as_null=True), nullable=True, comment=comment),
    )
    op.create_check_constraint(
        f"ck_{table}_{column}",
        table,
        f"{column} IS NULL OR jsonb_typeof({column}) = 'object'",
    )


def _spend_columns(table: str, spend_comment: str, count_comment: str, kind_comment: str) -> None:
    op.add_column(
        table,
        sa.Column(
            "tool_cost_usd", sa.Numeric(18, 8), nullable=False, server_default="0",
            comment=spend_comment,
        ),
    )
    op.add_column(
        table,
        sa.Column(
            "unpriced_tool_call_count", sa.Integer(), nullable=False, server_default="0",
            comment=count_comment,
        ),
    )
    op.add_column(
        table,
        sa.Column(
            "unpriced_by_kind", postgresql.JSONB(), nullable=False,
            server_default=sa.text("'{}'"), comment=kind_comment,
        ),
    )
    op.create_check_constraint(
        f"ck_{table}_unpriced_by_kind", table, "jsonb_typeof(unpriced_by_kind) = 'object'"
    )


def _drop_spend_columns(table: str) -> None:
    op.drop_constraint(f"ck_{table}_unpriced_by_kind", table, type_="check")
    op.drop_column(table, "unpriced_by_kind")
    op.drop_column(table, "unpriced_tool_call_count")
    op.drop_column(table, "tool_cost_usd")


def _create_cost_rows(name: str, index: str, comment: str) -> None:
    """A table of cost rows: a tenant, a UTC day and grain, and the measures."""
    op.create_table(
        name,
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant of the audit rows"),
        sa.Column("day", sa.Date(), nullable=False, comment="UTC day of the audit rows"),
        sa.Column(
            "cost_kind", sa.String(length=16), nullable=False,
            comment="model, tool, resource, prompt, skill or a2a_task",
        ),
        sa.Column("provider", sa.String(length=100), nullable=True, comment="Model provider (model rows)"),
        sa.Column("model_name", sa.String(length=200), nullable=True, comment="Model used (model rows)"),
        sa.Column(
            "target_id", sa.String(length=255), nullable=True,
            comment="MCP server, skill or agent card id (priced kinds)",
        ),
        sa.Column(
            "target_name", sa.String(length=255), nullable=True,
            comment="Its display name at roll-up time",
        ),
        sa.Column(
            "capability_name", sa.String(length=1024), nullable=True,
            comment="Tool, resource URI pattern match, prompt or card skill",
        ),
        sa.Column("group_id", sa.String(length=255), nullable=True, comment="Resource group of the rows"),
        sa.Column("user_id", sa.String(length=255), nullable=True, comment="End user of the rows"),
        sa.Column(
            "list_currency", sa.String(length=3), nullable=True,
            comment="ISO 4217 currency the declared price was listed in (priced kinds); NULL otherwise",
        ),
        sa.Column(
            "list_unit_price", sa.Numeric(24, 8), nullable=True,
            comment="Declared price per call in list_currency (priced kinds); NULL otherwise",
        ),
        sa.Column(
            "fx_rate", sa.Numeric(30, 18), nullable=True,
            comment="US dollars per unit of list_currency the price was charged at; NULL otherwise",
        ),
        sa.Column("calls", sa.BigInteger(), nullable=False, comment="Dispatched calls"),
        sa.Column(
            "failed_calls", sa.BigInteger(), nullable=False,
            comment=(
                "Dispatched calls with a non-2xx or error answer (charged unless their price "
                "entry charges on success)"
            ),
        ),
        sa.Column(
            "unpriced_calls", sa.BigInteger(), nullable=False,
            comment="Dispatched priceable calls with no declared price",
        ),
        sa.Column(
            "cost_usd", sa.Numeric(18, 8), nullable=False,
            comment="Sum of llm_estimated_cost_usd (model) or tool_cost_usd (priced kinds)",
        ),
        sa.Column("total_tokens", sa.BigInteger(), nullable=False, comment="Model rows only; 0 otherwise"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "day", "cost_kind", "provider", "model_name", "target_id",
            "target_name", "capability_name", "group_id", "user_id",
            "list_currency", "list_unit_price", "fx_rate",
            name=f"uq_{name}_grain",
            postgresql_nulls_not_distinct=True,
        ),
        sa.CheckConstraint(f"cost_kind IN ({_COST_KINDS})", name=f"ck_{name}_cost_kind"),
        sa.CheckConstraint(
            "calls >= 0 AND failed_calls >= 0 AND failed_calls <= calls "
            "AND unpriced_calls >= 0 AND unpriced_calls <= calls "
            "AND cost_usd >= 0 AND total_tokens >= 0",
            name=f"ck_{name}_counts",
        ),
        sa.CheckConstraint(
            "(cost_kind = 'model' AND unpriced_calls = 0) "
            "OR (cost_kind <> 'model' AND total_tokens = 0)",
            name=f"ck_{name}_kind_measures",
        ),
        sa.CheckConstraint(
            "(list_currency IS NULL) = (list_unit_price IS NULL) "
            "AND (list_currency IS NULL) = (fx_rate IS NULL) "
            "AND (list_currency IS NULL OR cost_kind <> 'model') "
            "AND (list_currency IS NULL OR (length(list_currency) = 3 "
            "AND upper(list_currency) = list_currency AND list_unit_price >= 0 AND fx_rate > 0 "
            "AND (list_currency <> 'USD' OR fx_rate = 1)))",
            name=f"ck_{name}_list_price",
        ),
        comment=comment,
    )
    op.create_index(index, name, ["tenant_id", "day"])


def upgrade() -> None:
    # -- Exchange rates --------------------------------------------------------
    op.create_table(
        "currency_rates",
        sa.Column(
            "id", sa.String(length=36), nullable=False,
            comment="Rate id, named by the price tables converted with it",
        ),
        sa.Column(
            "tenant_id", sa.String(length=255), nullable=False,
            comment="Tenant whose price tables use the rate",
        ),
        sa.Column(
            "currency", sa.String(length=3), nullable=False,
            comment="ISO 4217 code of the currency; never USD",
        ),
        sa.Column(
            "usd_per_unit", sa.Numeric(30, 18), nullable=False,
            comment="US dollars per one unit of the currency, exact; greater than 0",
        ),
        sa.Column(
            "effective_at", sa.DateTime(timezone=True), nullable=False,
            comment="When the rate took effect (when it was set); the latest per currency is in effect",
        ),
        sa.Column(
            "created_by", sa.String(length=255), nullable=False,
            comment="Administrator who set the rate",
        ),
        sa.Column(
            "source", sa.String(length=500), nullable=True,
            comment="Where the rate comes from, as the administrator noted it",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "currency", "effective_at", name="uq_currency_rates_effective"),
        sa.CheckConstraint(
            "length(currency) = 3 AND upper(currency) = currency AND currency <> 'USD'",
            name="ck_currency_rates_currency",
        ),
        sa.CheckConstraint("usd_per_unit > 0", name="ck_currency_rates_positive"),
        sa.CheckConstraint(
            "source IS NULL OR length(source) BETWEEN 1 AND 500",
            name="ck_currency_rates_source",
        ),
        comment="Exchange rates a tenant set for prices declared in a currency other than USD; history kept",
    )

    # -- Price tables --------------------------------------------------------
    _price_table(
        "mcp_servers", "tool_pricing",
        "Declared prices per tool call, resource read and prompt get, in US dollars as "
        "normalised by the control plane (with the declared currency and amounts beside "
        "them); NULL = nothing on this server is priced",
    )
    _price_table(
        "agent_skills", "pricing",
        "Declared price per invocation of this skill, in US dollars as normalised by the "
        "control plane (with the declared currency and amount beside it); NULL = unpriced",
    )
    _price_table(
        "agent_cards", "task_pricing",
        "Declared price per A2A task created at this agent, per card skill or default, in "
        "US dollars as normalised by the control plane (with the declared currency and "
        "amounts beside them); NULL = unpriced",
    )

    # -- The price of each call ----------------------------------------------
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_cost_usd", sa.Numeric(18, 8), nullable=True,
            comment=(
                "Declared price of a dispatched priced call of any kind (tool, resource, "
                "prompt, skill, A2A task); NULL = not priced"
            ),
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_unpriced", sa.Boolean(), nullable=True,
            comment="TRUE on a dispatched priceable call with no declared price; NULL otherwise",
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "priced_kind", sa.String(length=16), nullable=True,
            comment=(
                "Price kind of a dispatched priceable call: tool, resource, prompt, skill, "
                "a2a_task; NULL = not priceable or not dispatched"
            ),
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_charge_waived", sa.Boolean(), nullable=True,
            comment=(
                "TRUE on a dispatched priced call not charged because its price entry charges "
                "on success and the answer was an error; NULL otherwise"
            ),
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_list_currency", sa.String(length=3), nullable=True,
            comment=(
                "ISO 4217 currency the price table of a priced or waived call was declared in; "
                "NULL otherwise"
            ),
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_list_price", sa.Numeric(24, 8), nullable=True,
            comment=(
                "Declared price of a priced or waived call in tool_list_currency (the entry or "
                "default that priced it); NULL otherwise"
            ),
        ),
    )
    op.add_column(
        "proxy_logs",
        sa.Column(
            "tool_fx_rate", sa.Numeric(30, 18), nullable=True,
            comment=(
                "US dollars per unit of tool_list_currency the declared price was converted at "
                "(1 for USD); NULL otherwise"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_proxy_logs_tool_cost_nonneg", "proxy_logs",
        "tool_cost_usd IS NULL OR tool_cost_usd >= 0",
    )
    op.create_check_constraint(
        "ck_proxy_logs_tool_price_state", "proxy_logs",
        "(tool_unpriced IS NULL OR tool_unpriced) "
        "AND NOT (tool_cost_usd IS NOT NULL AND tool_unpriced IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_proxy_logs_priced_kind", "proxy_logs",
        f"priced_kind IS NULL OR priced_kind IN ({_PRICE_KINDS})",
    )
    op.create_check_constraint(
        "ck_proxy_logs_tool_charge_waived", "proxy_logs",
        "tool_charge_waived IS NULL "
        "OR (tool_charge_waived AND tool_cost_usd IS NULL AND tool_unpriced IS NULL)",
    )
    op.create_check_constraint(
        "ck_proxy_logs_priced_kind_state", "proxy_logs",
        "(priced_kind IS NULL) = "
        "(tool_cost_usd IS NULL AND tool_unpriced IS NULL AND tool_charge_waived IS NULL)",
    )
    op.create_check_constraint(
        "ck_proxy_logs_tool_list_state", "proxy_logs",
        "(tool_list_currency IS NULL) = (tool_list_price IS NULL) "
        "AND (tool_list_currency IS NULL) = (tool_fx_rate IS NULL) "
        "AND (tool_list_currency IS NULL) = (tool_cost_usd IS NULL AND tool_charge_waived IS NULL)",
    )
    op.create_check_constraint(
        "ck_proxy_logs_tool_list_values", "proxy_logs",
        "tool_list_currency IS NULL OR (length(tool_list_currency) = 3 "
        "AND upper(tool_list_currency) = tool_list_currency AND tool_list_price >= 0 "
        "AND tool_fx_rate > 0 AND (tool_list_currency <> 'USD' OR tool_fx_rate = 1))",
    )
    op.drop_index("ix_upl_tenant_timestamp", table_name="proxy_logs")
    op.create_index(
        "ix_proxy_logs_cost_day", "proxy_logs", ["tenant_id", "timestamp"],
        postgresql_include=[
            "proxy_type", "priced_kind", "tool_cost_usd", "tool_charge_waived",
            "llm_estimated_cost_usd", "tool_list_currency", "tool_list_price", "tool_fx_rate",
        ],
    )

    # -- Run and segment tool spend -------------------------------------------
    _spend_columns(
        "ai_system_runs",
        "Declared tool spend of the run; included in total_cost_usd",
        "Dispatched priceable calls of the run with no declared price, all kinds",
        "Unpriced dispatched calls per price kind; only non-zero kinds, keys sorted",
    )
    op.alter_column(
        "ai_system_runs", "total_cost_usd",
        existing_type=sa.Numeric(18, 8), existing_nullable=False,
        existing_server_default="0",
        comment=_RUN_TOTAL_COMMENT, existing_comment=_RUN_TOTAL_COMMENT_BEFORE,
    )
    _spend_columns(
        "ai_system_run_segments",
        "Declared tool spend of this system's part of the run; included in cost_usd",
        "Dispatched priceable calls of this part with no declared price, all kinds",
        "Unpriced dispatched calls of this part per price kind",
    )

    # -- The daily cost roll-up -----------------------------------------------
    _create_cost_rows(
        "cost_rollup_daily", "ix_cost_rollup_daily_tenant_day",
        "Governed cost per tenant, UTC day and grain, rolled up from the audit log",
    )
    _create_cost_rows(
        "cost_rollup_pruned_daily", "ix_cost_rollup_pruned_daily_tenant_day",
        "The part of a cost roll-up day whose audit rows retention deleted, per tenant, UTC day and grain",
    )

    op.create_table(
        "cost_rollup_days",
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant of the closed day"),
        sa.Column("day", sa.Date(), nullable=False, comment="The closed UTC day"),
        sa.Column(
            "closed_at", sa.DateTime(timezone=True), nullable=False,
            comment="When the day was (last) closed",
        ),
        sa.Column(
            "row_count", sa.BigInteger(), nullable=False,
            comment="Audit rows of the day the roll-up read",
        ),
        sa.Column(
            "source_max_created_at", sa.DateTime(timezone=True), nullable=True,
            comment="created_at of the last audit row read, in writer order; NULL = no rows",
        ),
        sa.Column(
            "source_max_id", sa.String(length=255), nullable=True,
            comment="id of the last audit row read, in writer order (created_at, id); NULL = no rows",
        ),
        sa.Column(
            "pruned_before", sa.DateTime(timezone=True), nullable=True,
            comment=(
                "Retention deleted the day's rolled-up audit rows before this instant; the day is "
                "never aggregated again from what is left. NULL = nothing pruned"
            ),
        ),
        sa.Column(
            "pruned_rows", sa.BigInteger(), nullable=False, server_default="0",
            comment="Audit rows of the day retention deleted after they were rolled up",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id", "day", name="pk_cost_rollup_days"),
        sa.CheckConstraint(
            "row_count >= 0 "
            "AND (source_max_id IS NULL) = (source_max_created_at IS NULL) "
            "AND (row_count = 0) = (source_max_id IS NULL)",
            name="ck_cost_rollup_days_source",
        ),
        sa.CheckConstraint(
            "pruned_rows >= 0 AND pruned_rows <= row_count "
            "AND (pruned_before IS NULL) = (pruned_rows = 0)",
            name="ck_cost_rollup_days_pruned",
        ),
        sa.CheckConstraint(
            "pruned_before IS NULL OR (pruned_before > (day::timestamp AT TIME ZONE 'UTC') "
            "AND pruned_before <= ((day + 1)::timestamp AT TIME ZONE 'UTC'))",
            name="ck_cost_rollup_days_pruned_in_day",
        ),
        comment="Closed UTC days of the cost roll-up; the audit prune waits for a day's row",
    )

    # -- Batch reservations ----------------------------------------------------
    op.add_column(
        "batch_jobs",
        sa.Column(
            "reserved_cost_micros", sa.BigInteger(), nullable=True,
            comment=(
                "Cost reserved against the run and budgets before submission (micro-USD): "
                "the batch's estimated maximum; NULL = nothing reserved"
            ),
        ),
    )
    op.add_column(
        "batch_jobs",
        sa.Column(
            "settled_cost_micros", sa.BigInteger(), nullable=True,
            comment=(
                "Cost settled against the reservation as results arrive (micro-USD); "
                "NULL = nothing settled yet"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_batch_jobs_reserved_cost_nonneg", "batch_jobs",
        "reserved_cost_micros IS NULL OR reserved_cost_micros >= 0",
    )
    op.create_check_constraint(
        "ck_batch_jobs_settled_cost_nonneg", "batch_jobs",
        "settled_cost_micros IS NULL OR settled_cost_micros >= 0",
    )
    op.alter_column(
        "agent_skills", "metadata",
        existing_type=sa.JSON(), existing_nullable=True,
        comment=_SKILL_METADATA_COMMENT, existing_comment=_SKILL_METADATA_COMMENT_BEFORE,
    )
    op.add_column(
        "tenants",
        sa.Column(
            "max_price_per_call_micros", sa.BigInteger(), nullable=False,
            server_default=sa.text("1000000000"),
            comment=(
                "The tenant's maximum price per call (micro-USD, after conversion): a declared price "
                "above it is refused at save and at call. Within BRUTOR_TOOL_PRICE_CEILING_USD"
            ),
        ),
    )
    op.create_check_constraint(
        "ck_tenants_max_price_per_call", "tenants", "max_price_per_call_micros >= 0",
    )


def downgrade() -> None:
    op.drop_constraint("ck_tenants_max_price_per_call", "tenants", type_="check")
    op.drop_column("tenants", "max_price_per_call_micros")
    op.drop_constraint("ck_batch_jobs_settled_cost_nonneg", "batch_jobs", type_="check")
    op.drop_constraint("ck_batch_jobs_reserved_cost_nonneg", "batch_jobs", type_="check")
    op.drop_column("batch_jobs", "settled_cost_micros")
    op.drop_column("batch_jobs", "reserved_cost_micros")

    op.drop_table("cost_rollup_days")
    op.drop_index("ix_cost_rollup_pruned_daily_tenant_day", table_name="cost_rollup_pruned_daily")
    op.drop_table("cost_rollup_pruned_daily")
    op.drop_index("ix_cost_rollup_daily_tenant_day", table_name="cost_rollup_daily")
    op.drop_table("cost_rollup_daily")

    _drop_spend_columns("ai_system_run_segments")
    op.alter_column(
        "ai_system_runs", "total_cost_usd",
        existing_type=sa.Numeric(18, 8), existing_nullable=False,
        existing_server_default="0",
        comment=_RUN_TOTAL_COMMENT_BEFORE, existing_comment=_RUN_TOTAL_COMMENT,
    )
    _drop_spend_columns("ai_system_runs")

    op.drop_index("ix_proxy_logs_cost_day", table_name="proxy_logs")
    op.create_index("ix_upl_tenant_timestamp", "proxy_logs", ["tenant_id", "timestamp"])
    op.drop_constraint("ck_proxy_logs_tool_list_values", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_tool_list_state", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_priced_kind_state", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_tool_charge_waived", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_priced_kind", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_tool_price_state", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_tool_cost_nonneg", "proxy_logs", type_="check")
    op.drop_column("proxy_logs", "tool_fx_rate")
    op.drop_column("proxy_logs", "tool_list_price")
    op.drop_column("proxy_logs", "tool_list_currency")
    op.drop_column("proxy_logs", "tool_charge_waived")
    op.drop_column("proxy_logs", "priced_kind")
    op.drop_column("proxy_logs", "tool_unpriced")
    op.drop_column("proxy_logs", "tool_cost_usd")

    for table, column in (
        ("agent_cards", "task_pricing"),
        ("agent_skills", "pricing"),
        ("mcp_servers", "tool_pricing"),
    ):
        op.drop_constraint(f"ck_{table}_{column}", table, type_="check")
        op.drop_column(table, column)
    op.alter_column(
        "agent_skills", "metadata",
        existing_type=sa.JSON(), existing_nullable=True,
        comment=_SKILL_METADATA_COMMENT_BEFORE, existing_comment=_SKILL_METADATA_COMMENT,
    )

    op.drop_table("currency_rates")
