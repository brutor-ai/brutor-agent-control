# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Declared tool prices in the schema.

* `mcp_servers.tool_pricing`, `agent_skills.pricing` and
  `agent_cards.task_pricing` hold a price table: NULL or a JSON object.
* `proxy_logs` carries, on a dispatched priceable call, its declared price
  (`tool_cost_usd`, never negative), or the mark that it had none
  (`tool_unpriced`, only ever TRUE), or the mark that its priced charge was
  waived (`tool_charge_waived`, only ever TRUE: its price entry charges on
  success and the answer was an error), never two of them, and its price
  kind (`priced_kind`, one of five) exactly when one of them is set.
  `ix_proxy_logs_cost_day` replaces the plain `(tenant_id, timestamp)` index
  and carries the cost columns.
* Runs and segments carry their declared tool spend, their unpriced calls and
  those calls per kind (an object).
  A priced or waived row also carries its list price (`tool_list_currency`,
  `tool_list_price`, `tool_fx_rate`: all three or none, exactly on a priced
  or waived row, a US-dollar list price at rate 1).
* `currency_rates` keeps every exchange rate a tenant set (US dollars per
  unit, positive, never for USD, one per tenant, currency and instant).
* `cost_rollup_daily` holds the governed cost per tenant, UTC day and grain
  (one row per grain, NULLs not distinct, the list price part of the grain);
  `cost_rollup_days` the days closed, with the last audit row read in writer
  order and what retention pruned of the day (when and how many).
* `batch_jobs` carries what a batch reserved before submission and what has
  settled (micro-USD, never negative).

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision to
a fresh database, downgrades it one step, applies it again, and probes each
rule with rows it must accept or refuse.
"""

from __future__ import annotations

import importlib.util
import itertools
import os
from pathlib import Path

import pytest

from app.constants.pricing import COST_KINDS, PRICE_KINDS
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from app.database.models.batch_job import BatchJob
from app.database.models.cost_rollup import GRAIN_COLUMNS, CostRollupDaily, CostRollupDay, CostRollupPruned
from app.database.models.mcp_server import MCPServer
from app.database.models.proxy_log import ProxyLog

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a017_tool_prices"
PREVIOUS = "a016_approval_reminders"

#: (table, column): (nullable, comment) — every column the revision adds to
#: an existing table, with the meaning it is documented by.
NEW_COLUMNS = {
    ("mcp_servers", "tool_pricing"): (
        True,
        "Declared prices per tool call, resource read and prompt get, in US dollars as "
        "normalised by the control plane (with the declared currency and amounts beside "
        "them); NULL = nothing on this server is priced",
    ),
    ("agent_skills", "pricing"): (
        True,
        "Declared price per invocation of this skill, in US dollars as normalised by the "
        "control plane (with the declared currency and amount beside it); NULL = unpriced",
    ),
    ("agent_cards", "task_pricing"): (
        True,
        "Declared price per A2A task created at this agent, per card skill or default, in "
        "US dollars as normalised by the control plane (with the declared currency and "
        "amounts beside them); NULL = unpriced",
    ),
    ("proxy_logs", "tool_cost_usd"): (
        True,
        "Declared price of a dispatched priced call of any kind (tool, resource, prompt, "
        "skill, A2A task); NULL = not priced",
    ),
    ("proxy_logs", "tool_unpriced"): (
        True,
        "TRUE on a dispatched priceable call with no declared price; NULL otherwise",
    ),
    ("proxy_logs", "tool_charge_waived"): (
        True,
        "TRUE on a dispatched priced call not charged because its price entry charges on "
        "success and the answer was an error; NULL otherwise",
    ),
    ("proxy_logs", "priced_kind"): (
        True,
        "Price kind of a dispatched priceable call: tool, resource, prompt, skill, "
        "a2a_task; NULL = not priceable or not dispatched",
    ),
    ("proxy_logs", "tool_list_currency"): (
        True,
        "ISO 4217 currency the price table of a priced or waived call was declared in; "
        "NULL otherwise",
    ),
    ("proxy_logs", "tool_list_price"): (
        True,
        "Declared price of a priced or waived call in tool_list_currency (the entry or "
        "default that priced it); NULL otherwise",
    ),
    ("proxy_logs", "tool_fx_rate"): (
        True,
        "US dollars per unit of tool_list_currency the declared price was converted at "
        "(1 for USD); NULL otherwise",
    ),
    ("ai_system_runs", "tool_cost_usd"): (
        False, "Declared tool spend of the run; included in total_cost_usd",
    ),
    ("ai_system_runs", "unpriced_tool_call_count"): (
        False, "Dispatched priceable calls of the run with no declared price, all kinds",
    ),
    ("ai_system_runs", "unpriced_by_kind"): (
        False, "Unpriced dispatched calls per price kind; only non-zero kinds, keys sorted",
    ),
    ("ai_system_run_segments", "tool_cost_usd"): (
        False, "Declared tool spend of this system's part of the run; included in cost_usd",
    ),
    ("ai_system_run_segments", "unpriced_tool_call_count"): (
        False, "Dispatched priceable calls of this part with no declared price, all kinds",
    ),
    ("ai_system_run_segments", "unpriced_by_kind"): (
        False, "Unpriced dispatched calls of this part per price kind",
    ),
    ("batch_jobs", "reserved_cost_micros"): (
        True,
        "Cost reserved against the run and budgets before submission (micro-USD): the "
        "batch's estimated maximum; NULL = nothing reserved",
    ),
    ("batch_jobs", "settled_cost_micros"): (
        True,
        "Cost settled against the reservation as results arrive (micro-USD); NULL = "
        "nothing settled yet",
    ),
}

MODELS = {
    "mcp_servers": MCPServer,
    "agent_skills": AgentSkill,
    "agent_cards": AgentCard,
    "proxy_logs": ProxyLog,
    "ai_system_runs": AISystemRun,
    "ai_system_run_segments": AISystemRunSegment,
    "batch_jobs": BatchJob,
}

PRICE_TABLE_CHECKS = {
    ("mcp_servers", "tool_pricing"): "ck_mcp_servers_tool_pricing",
    ("agent_skills", "pricing"): "ck_agent_skills_pricing",
    ("agent_cards", "task_pricing"): "ck_agent_cards_task_pricing",
}

PROXY_CHECKS = (
    "ck_proxy_logs_tool_cost_nonneg",
    "ck_proxy_logs_tool_price_state",
    "ck_proxy_logs_priced_kind",
    "ck_proxy_logs_tool_charge_waived",
    "ck_proxy_logs_priced_kind_state",
    "ck_proxy_logs_tool_list_state",
    "ck_proxy_logs_tool_list_values",
)

BATCH_CHECKS = (
    "ck_batch_jobs_reserved_cost_nonneg",
    "ck_batch_jobs_settled_cost_nonneg",
)

#: Every name the revision spells out, in the order the upgrade creates it
#: (the price tables' and the spend columns' CHECKs are named by their helper
#: from the table and column, and are checked by table order below).
ADDED = [
    "currency_rates",
    "priced_kind", "tool_charge_waived", "tool_list_currency", "tool_list_price", "tool_fx_rate",
    *PROXY_CHECKS, "ix_proxy_logs_cost_day",
    "cost_rollup_daily", "ix_cost_rollup_daily_tenant_day",
    "cost_rollup_pruned_daily", "ix_cost_rollup_pruned_daily_tenant_day", "cost_rollup_days",
    "reserved_cost_micros", "settled_cost_micros", *BATCH_CHECKS,
    "max_price_per_call_micros", "ck_tenants_max_price_per_call",
]


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _price_state_is_coherent(cost: bool, unpriced, kind: bool, waived=None) -> bool:
    """The rule for one row, stated case by case: `cost` is the price set,
    `unpriced` and `waived` are None / False / True, `kind` is the price kind
    set."""
    if unpriced is False or waived is False:
        return False  # a mark is TRUE or absent, never FALSE
    if sum((cost, bool(unpriced), bool(waived))) > 1:
        return False  # two states at once
    return kind == (cost or bool(unpriced) or bool(waived))  # the kind exactly when one is set


class TestRevision:
    def test_it_follows_run_continuity(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) == 16

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_the_skill_metadata_comment_no_longer_lists_the_retired_cost_estimate(self):
        from app.database.models.agent_skill import AgentSkill

        module = _revision()
        comment = AgentSkill.__table__.c.metadata.comment
        assert "cost_estimate_usd" not in comment and "cost_estimate_usd" not in module._SKILL_METADATA_COMMENT
        # The column's comment has changed since (skl1_conformance: the
        # specification's string map, no product key at all).
        assert "string" in comment and "Never product policy" in comment
        assert module._SKILL_METADATA_COMMENT_BEFORE.replace(
            '            "cost_estimate_usd": 0.05,\n', ""
        ) == module._SKILL_METADATA_COMMENT

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE "):
            assert verb not in text, verb

    def test_its_downgrade_reverses_the_upgrade_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def upgrade", 1)[1].split("def downgrade", 1)

        def order(body: str, names) -> list[str]:
            for name in names:
                assert f'"{name}"' in body, name
            return sorted(names, key=lambda name: body.index(f'"{name}"'))

        assert order(up, ADDED) == ADDED
        assert order(down, ADDED) == list(reversed(ADDED))
        tables = ["mcp_servers", "agent_skills", "agent_cards"]
        assert order(up, tables) == tables
        assert order(down.split("for table, column in", 1)[1], tables) == list(reversed(tables))
        spend = ["ai_system_runs", "ai_system_run_segments"]
        assert order(up, spend) == spend
        assert order(down, spend) == list(reversed(spend))

    def test_the_old_cost_index_is_replaced_not_duplicated(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        assert 'op.drop_index("ix_upl_tenant_timestamp"' in up
        assert 'op.create_index("ix_upl_tenant_timestamp"' in down

    def test_the_vocabularies_are_the_constants(self):
        module = _revision()
        assert module._PRICE_KINDS == ", ".join(f"'{k}'" for k in PRICE_KINDS)
        assert module._COST_KINDS == ", ".join(f"'{k}'" for k in COST_KINDS)
        assert PRICE_KINDS == ("tool", "resource", "prompt", "skill", "a2a_task")
        assert COST_KINDS == ("model", *PRICE_KINDS)


class TestModel:
    @pytest.mark.parametrize(("table", "column"), sorted(NEW_COLUMNS))
    def test_every_new_column(self, table, column):
        nullable, comment = NEW_COLUMNS[(table, column)]
        col = MODELS[table].__table__.c[column]
        assert col.nullable is nullable
        assert col.comment == comment

    @pytest.mark.parametrize(("table", "column"), sorted(PRICE_TABLE_CHECKS))
    def test_a_price_table_is_jsonb_and_checked(self, table, column):
        from sqlalchemy.dialects.postgresql import JSONB

        model = MODELS[table].__table__
        assert isinstance(model.c[column].type, JSONB)
        assert PRICE_TABLE_CHECKS[(table, column)] in {c.name for c in model.constraints}

    def test_the_proxy_log_checks_and_the_cost_index(self):
        table = ProxyLog.__table__
        names = {c.name for c in table.constraints}
        for name in PROXY_CHECKS:
            assert name in names, name
        assert table.c.tool_cost_usd.type.precision == 18
        assert table.c.tool_cost_usd.type.scale == 8
        assert table.c.priced_kind.type.length == 16
        indexes = {i.name: i for i in table.indexes}
        assert "ix_upl_tenant_timestamp" not in indexes
        index = indexes["ix_proxy_logs_cost_day"]
        assert [c.name for c in index.columns] == ["tenant_id", "timestamp"]
        assert index.dialect_options["postgresql"]["include"] == [
            "proxy_type", "priced_kind", "tool_cost_usd", "tool_charge_waived",
            "llm_estimated_cost_usd", "tool_list_currency", "tool_list_price", "tool_fx_rate",
        ]
        assert (table.c.tool_list_price.type.precision, table.c.tool_list_price.type.scale) == (24, 8)
        assert (table.c.tool_fx_rate.type.precision, table.c.tool_fx_rate.type.scale) == (30, 18)
        assert table.c.tool_list_currency.type.length == 3

    def test_the_batch_reservation_columns_are_checked(self):
        from sqlalchemy import BigInteger

        table = BatchJob.__table__
        for column in ("reserved_cost_micros", "settled_cost_micros"):
            assert isinstance(table.c[column].type, BigInteger), column
        names = {c.name for c in table.constraints}
        for name in BATCH_CHECKS:
            assert name in names, name

    def test_the_proxy_log_to_dict_carries_the_price(self):
        from decimal import Decimal

        row = ProxyLog(
            id="pl-1", tenant_id="t1", proxy_type="mcp",
            tool_cost_usd=Decimal("0.40000000"), priced_kind="tool",
        )
        data = row.to_dict()
        assert data["tool_cost_usd"] == 0.4
        assert data["tool_unpriced"] is None
        assert data["priced_kind"] == "tool"
        unpriced = ProxyLog(id="pl-2", tenant_id="t1", proxy_type="mcp", tool_unpriced=True, priced_kind="resource")
        data = unpriced.to_dict()
        assert (data["tool_cost_usd"], data["tool_unpriced"], data["priced_kind"]) == (None, True, "resource")
        assert data["tool_charge_waived"] is None
        waived = ProxyLog(id="pl-4", tenant_id="t1", proxy_type="mcp", tool_charge_waived=True, priced_kind="tool")
        data = waived.to_dict()
        assert (data["tool_cost_usd"], data["tool_unpriced"], data["tool_charge_waived"], data["priced_kind"]) == (
            None, None, True, "tool",
        )
        plain = ProxyLog(id="pl-3", tenant_id="t1", proxy_type="llm").to_dict()
        assert (
            plain["tool_cost_usd"], plain["tool_unpriced"], plain["tool_charge_waived"], plain["priced_kind"],
        ) == (None, None, None, None)

    def test_the_price_columns_are_outside_the_chain_as_metering(self):
        from app.services.audit_chain_canonical import CHAIN_EXCLUDED_COLUMNS, V6_FIELDS

        for column in (
            "tool_cost_usd", "tool_unpriced", "tool_charge_waived", "priced_kind",
            "tool_list_currency", "tool_list_price", "tool_fx_rate",
        ):
            assert CHAIN_EXCLUDED_COLUMNS[column] == "Metering", column
            assert column not in V6_FIELDS, column

    def test_run_and_segment_to_dict_carry_the_tool_spend(self):
        from decimal import Decimal

        run = AISystemRun(
            id="run-1", tenant_id="t1", root_task_id="root-1", ai_system_id="sys-1",
            total_cost_usd=Decimal("1.5"), tool_cost_usd=Decimal("0.4"),
            unpriced_tool_call_count=2, unpriced_by_kind={"resource": 1, "tool": 1},
        )
        data = run.to_dict()
        assert data["tool_cost_usd"] == 0.4
        assert data["unpriced_tool_call_count"] == 2
        assert data["unpriced_by_kind"] == {"resource": 1, "tool": 1}
        bare = AISystemRun(id="run-2", tenant_id="t1", root_task_id="root-2", ai_system_id="sys-1").to_dict()
        assert (bare["tool_cost_usd"], bare["unpriced_tool_call_count"], bare["unpriced_by_kind"]) == (0.0, 0, {})

        segment = AISystemRunSegment(
            id="seg-1", tenant_id="t1", run_id="run-1", root_task_id="root-1",
            root_system_id="sys-1", segment_system_id="sys-2", outcome="answered",
            tool_cost_usd=Decimal("0.25"), unpriced_tool_call_count=1, unpriced_by_kind={"skill": 1},
        )
        data = segment.to_dict()
        assert (data["tool_cost_usd"], data["unpriced_tool_call_count"], data["unpriced_by_kind"]) == (
            0.25, 1, {"skill": 1},
        )

    def test_the_run_and_segment_checks(self):
        assert "ck_ai_system_runs_unpriced_by_kind" in {c.name for c in AISystemRun.__table__.constraints}
        assert "ck_ai_system_run_segments_unpriced_by_kind" in {
            c.name for c in AISystemRunSegment.__table__.constraints
        }
        assert "declared tool spend" in AISystemRun.__table__.c.total_cost_usd.comment

    def test_price_tables_are_in_to_dict(self):
        table = {"currency": "USD", "default_per_call": 0.4}
        data = MCPServer(id="s1", tenant_id="t1", name="s", base_url="http://x", tool_pricing=table).to_dict()
        assert (data["tool_pricing"], data["tool_pricing_normalised"]) == (table, table)
        card = AgentCard(id="c1", tenant_id="t1", name="c", card_json={},
                         task_pricing={"currency": "USD", "default_per_task": 0.5})
        assert card.to_dict()["task_pricing"] == {"currency": "USD", "default_per_task": 0.5}
        assert "task_pricing" not in card.card_json
        skill = AgentSkill(id="skill-1", tenant_id="t1", name="s", description="d",
                           pricing={"currency": "USD", "per_invocation": 0.15})
        assert skill.to_dict()["pricing"] == {"currency": "USD", "per_invocation": 0.15}
        assert skill.to_dict()["pricing_normalised"] == {"currency": "USD", "per_invocation": 0.15}

    def test_the_roll_up_tables(self):
        daily = CostRollupDaily.__table__
        assert GRAIN_COLUMNS == (
            "tenant_id", "day", "cost_kind", "provider", "model_name", "target_id",
            "target_name", "capability_name", "group_id", "user_id",
            "list_currency", "list_unit_price", "fx_rate",
        )
        (grain,) = [c for c in daily.constraints if c.name == "uq_cost_rollup_daily_grain"]
        assert [c.name for c in grain.columns] == list(GRAIN_COLUMNS)
        assert grain.dialect_options["postgresql"]["nulls_not_distinct"] is True
        (index,) = [i for i in daily.indexes if i.name == "ix_cost_rollup_daily_tenant_day"]
        assert [c.name for c in index.columns] == ["tenant_id", "day"]
        for name in ("calls", "failed_calls", "unpriced_calls", "cost_usd", "total_tokens", "tenant_id", "day", "cost_kind"):
            assert daily.c[name].nullable is False, name
        for name in GRAIN_COLUMNS[3:]:
            assert daily.c[name].nullable is True, name
        assert daily.c.cost_usd.type.precision == 18 and daily.c.cost_usd.type.scale == 8
        days = CostRollupDay.__table__
        assert [c.name for c in days.primary_key.columns] == ["tenant_id", "day"]
        assert days.c.closed_at.nullable is False and days.c.row_count.nullable is False
        assert days.c.pruned_before.nullable is True and days.c.pruned_rows.nullable is False
        assert {"ck_cost_rollup_days_pruned", "ck_cost_rollup_days_pruned_in_day"} <= {
            c.name for c in days.constraints
        }
        assert "ck_cost_rollup_daily_list_price" in {c.name for c in daily.constraints}
        # What retention deleted of a day: the same columns and grain under its own names.
        pruned = CostRollupPruned.__table__
        assert [c.name for c in pruned.columns] == [c.name for c in daily.columns]
        (pruned_grain,) = [c for c in pruned.constraints if c.name == "uq_cost_rollup_pruned_daily_grain"]
        assert [c.name for c in pruned_grain.columns] == list(GRAIN_COLUMNS)
        assert pruned_grain.dialect_options["postgresql"]["nulls_not_distinct"] is True
        assert {i.name for i in pruned.indexes} == {"ix_cost_rollup_pruned_daily_tenant_day"}
        assert {"ck_cost_rollup_pruned_daily_list_price", "ck_cost_rollup_pruned_daily_counts"} <= {
            c.name for c in pruned.constraints
        }

    def test_the_currency_rates_table(self):
        from app.database.models.currency_rate import CurrencyRate

        table = CurrencyRate.__table__
        assert (table.c.usd_per_unit.type.precision, table.c.usd_per_unit.type.scale) == (30, 18)
        for name in ("id", "tenant_id", "currency", "usd_per_unit", "effective_at", "created_by"):
            assert table.c[name].nullable is False, name
        assert table.c.source.nullable is True
        names = {c.name for c in table.constraints}
        assert {
            "uq_currency_rates_effective", "ck_currency_rates_currency",
            "ck_currency_rates_positive", "ck_currency_rates_source",
        } <= names

    def test_the_proxy_log_to_dict_carries_the_list_price_exactly(self):
        from decimal import Decimal

        row = ProxyLog(
            id="pl-5", tenant_id="t1", proxy_type="mcp", tool_cost_usd=Decimal("0.40045100"),
            priced_kind="tool", tool_list_currency="EUR", tool_list_price=Decimal("0.37000000"),
            tool_fx_rate=Decimal("1.082300000000000000"),
        )
        data = row.to_dict()
        assert (data["tool_list_currency"], data["tool_list_price"], data["tool_fx_rate"]) == (
            "EUR", "0.37", "1.0823",
        )


def _pg_skip():
    return pytest.mark.skipif(
        os.environ.get("BRUTOR_PG_TESTS") != "1",
        reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
    )


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("tool_prices"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", *args],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
        engine.dispose()
        # Down to the previous revision: every column, index and table goes and the old index
        # comes back. Then up again.
        alembic("downgrade", PREVIOUS)
        down = inspect(create_engine(url, future=True))
        left = {
            (table, column)
            for (table, column) in NEW_COLUMNS
            if column in {c["name"] for c in down.get_columns(table)}
        }
        tables_left = {"cost_rollup_daily", "cost_rollup_pruned_daily", "cost_rollup_days", "currency_rates"} & set(down.get_table_names())
        proxy_indexes = {i["name"] for i in down.get_indexes("proxy_logs")}
        run_comment = {c["name"]: c.get("comment") for c in down.get_columns("ai_system_runs")}["total_cost_usd"]
        skill_meta = {c["name"]: c.get("comment") for c in down.get_columns("agent_skills")}["metadata"]
        down.bind.dispose()
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        engine.after_downgrade = {
            "columns": left,
            "tables": tables_left,
            "old_index_back": "ix_upl_tenant_timestamp" in proxy_indexes,
            "cost_index_gone": "ix_proxy_logs_cost_day" not in proxy_indexes,
            "run_comment": run_comment,
            "skill_metadata_lists_cost_estimate": "cost_estimate_usd" in skill_meta,
        }
        yield engine
        engine.dispose()


def _refused(engine, sql: str, **params) -> bool:
    from sqlalchemy import text
    from sqlalchemy.exc import DataError, IntegrityError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(sql), params)
        except (IntegrityError, DataError):  # a CHECK, or a value the column cannot hold
            tx.rollback()
            return True
        tx.rollback()
        return False


_PROXY_INSERT = (
    "INSERT INTO proxy_logs (id, tenant_id, proxy_type, end_user_session_id, http_method, endpoint, "
    "success, tool_cost_usd, tool_unpriced, tool_charge_waived, priced_kind, tool_list_currency, "
    "tool_list_price, tool_fx_rate) VALUES "
    "('pl-x','t1','mcp','','POST','/v1/proxy/mcp/s1',true,:cost,:unpriced,:waived,:kind,"
    ":list_currency,:list_price,:fx_rate)"
)


def _proxy(cost=None, unpriced=None, waived=None, kind=None, **list_price):
    """A proxy row's price columns; a priced or waived row gets the US-dollar
    list price of its cost unless the case states another."""
    listed = cost is not None or waived is not None
    row = dict(
        cost=cost, unpriced=unpriced, waived=waived, kind=kind,
        list_currency="USD" if listed else None,
        list_price=(cost or "0") if listed else None,
        fx_rate="1" if listed else None,
    )
    row.update(list_price)
    return row

_ROLLUP_INSERT = (
    "INSERT INTO cost_rollup_daily (tenant_id, day, cost_kind, provider, model_name, target_id, "
    "target_name, capability_name, group_id, user_id, calls, failed_calls, unpriced_calls, "
    "cost_usd, total_tokens) VALUES ('t1', DATE '2026-11-22', :kind, :provider, NULL, :target, "
    "NULL, :item, NULL, :user, :calls, :failed, :unpriced, :cost, :tokens)"
)


def _rollup(**over):
    row = dict(kind="tool", provider=None, target="s1", item="screen_entity", user=None,
               calls=3, failed=1, unpriced=0, cost="1.2", tokens=0)
    row.update(over)
    return row


@_pg_skip()
class TestOnPostgres:
    def test_the_downgrade_removed_everything_and_restored_the_old_index(self, engine):
        assert engine.after_downgrade == {
            "columns": set(),
            "tables": set(),
            "old_index_back": True,
            "cost_index_gone": True,
            "run_comment": "Cost per completed run lives here — the CFO-facing number",
            "skill_metadata_lists_cost_estimate": True,
        }

    def test_after_the_upgrade_the_skill_metadata_comment_has_no_cost_estimate(self, engine):
        from sqlalchemy import inspect

        comment = {c["name"]: c.get("comment") for c in inspect(engine).get_columns("agent_skills")}["metadata"]
        assert "cost_estimate_usd" not in comment

    def test_every_new_column_has_its_comment(self, engine):
        from sqlalchemy import inspect

        inspector = inspect(engine)
        for (table, column), (nullable, comment) in NEW_COLUMNS.items():
            columns = {c["name"]: c for c in inspector.get_columns(table)}
            assert columns[column]["comment"] == comment, (table, column)
            assert columns[column]["nullable"] is nullable, (table, column)

    @pytest.mark.parametrize(("table", "column"), sorted(PRICE_TABLE_CHECKS))
    @pytest.mark.parametrize(
        ("value", "refused"),
        [(None, False), ("{}", False), ('{"currency": "USD"}', False),
         ("[]", True), ('"USD"', True), ("0.4", True), ("null", True), ("true", True)],
    )
    def test_a_price_table_is_null_or_an_object(self, engine, table, column, value, refused):
        from sqlalchemy import text

        inserts = {
            "mcp_servers": (
                "INSERT INTO mcp_servers (id, tenant_id, name, base_url, mcp_endpoint_path, tool_pricing) "
                "VALUES ('s-x','t1','s','http://x','', CAST(:v AS JSONB))"
            ),
            "agent_skills": (
                "INSERT INTO agent_skills (id, tenant_id, name, description, skill_md_content, "
                "skill_md_hash, version, status, enabled, execution_count, pricing) VALUES "
                "('skill-x','t1','s','d','# s','h','1.0.0','DRAFT',true,0, CAST(:v AS JSONB))"
            ),
            "agent_cards": (
                "INSERT INTO agent_cards (id, tenant_id, name, card_json, task_pricing) "
                "VALUES ('card-x','t1','c','{}', CAST(:v AS JSONB))"
            ),
        }
        with engine.connect() as c:
            # Probe with whatever NOT NULL columns the table has filled by
            # its defaults; a refusal must name this column's CHECK.
            tx = c.begin()
            try:
                c.execute(text(inserts[table]), {"v": value})
                outcome = None
            except Exception as exc:  # noqa: BLE001 — the probe reads the refusal's name
                outcome = str(exc)
            tx.rollback()
        if refused:
            assert outcome is not None and PRICE_TABLE_CHECKS[(table, column)] in outcome, outcome
        else:
            assert outcome is None, outcome

    @pytest.mark.parametrize(
        ("cost", "unpriced", "waived", "kind"),
        list(itertools.product((False, True), (None, False, True), (None, False, True), (False, True))),
        ids=lambda v: {None: "null", False: "unset", True: "set"}[v],
    )
    def test_the_price_state_rule_over_every_combination(self, engine, cost, unpriced, waived, kind):
        refused = _refused(
            engine, _PROXY_INSERT, **_proxy(
                cost="0.4" if cost else None, unpriced=unpriced, waived=waived,
                kind="tool" if kind else None,
            ),
        )
        assert refused is not _price_state_is_coherent(cost, unpriced, kind, waived)

    def test_the_named_price_states(self):
        """The rule's cases, written out (the parametrized test covers all 36)."""
        assert _price_state_is_coherent(False, None, False)  # not priceable, refused, not dispatched
        assert _price_state_is_coherent(True, None, True)  # priced
        assert _price_state_is_coherent(False, True, True)  # unpriced
        assert not _price_state_is_coherent(True, True, True)  # both
        assert not _price_state_is_coherent(True, None, False)  # a price with no kind
        assert not _price_state_is_coherent(False, True, False)  # unpriced with no kind
        assert not _price_state_is_coherent(False, None, True)  # a kind with neither
        assert not _price_state_is_coherent(False, False, False)  # FALSE is never stored
        assert _price_state_is_coherent(False, None, True, waived=True)  # waived
        assert not _price_state_is_coherent(True, None, True, waived=True)  # waived with a price
        assert not _price_state_is_coherent(False, True, True, waived=True)  # waived and unpriced
        assert not _price_state_is_coherent(False, None, False, waived=True)  # waived with no kind
        assert not _price_state_is_coherent(False, None, False, waived=False)  # FALSE is never stored

    @pytest.mark.parametrize(
        ("cost", "refused"), [("0", False), ("0.000001", False), ("1000", False), ("-0.00000001", True)]
    )
    def test_a_declared_price_is_never_negative(self, engine, cost, refused):
        assert _refused(engine, _PROXY_INSERT, **_proxy(cost=cost, kind="tool")) is refused

    @pytest.mark.parametrize("kind", [*PRICE_KINDS, "Tool", "model", "llm", ""])
    def test_the_price_kind_vocabulary(self, engine, kind):
        refused = _refused(engine, _PROXY_INSERT, **_proxy(cost="0.1", kind=kind))
        assert refused is (kind not in PRICE_KINDS)

    @pytest.mark.parametrize("column", ["reserved_cost_micros", "settled_cost_micros"])
    @pytest.mark.parametrize(("value", "refused"), [(None, False), (0, False), (2_500_000, False), (-1, True)])
    def test_a_batch_reservation_is_never_negative(self, engine, column, value, refused):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(
                    f"INSERT INTO batch_jobs (id, tenant_id, provider, model, endpoint, completion_window, "
                    f"status, total_requests, completed_requests, failed_requests, {column}) VALUES "
                    f"('btj-x','t1','openai','gpt','/v1/chat/completions','24h','pending',0,0,0,:v)"
                ), {"v": value})
                outcome = None
            except Exception as exc:  # noqa: BLE001 — the probe reads the refusal's name
                outcome = str(exc)
            tx.rollback()
        if refused:
            name = "ck_batch_jobs_reserved_cost_nonneg" if column.startswith("reserved") else (
                "ck_batch_jobs_settled_cost_nonneg"
            )
            assert outcome is not None and name in outcome, outcome
        else:
            assert outcome is None, outcome

    def test_a_price_keeps_eight_decimals(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_PROXY_INSERT), _proxy(cost=0.000001, kind="skill", list_price="0.000001"))
            value = c.execute(text("SELECT tool_cost_usd::text FROM proxy_logs WHERE id = 'pl-x'")).scalar()
            tx.rollback()
        assert value == "0.00000100"

    def test_the_cost_index_includes_the_cost_columns(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            defs = dict(c.execute(text(
                "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'proxy_logs'"
            )).all())
        assert "ix_upl_tenant_timestamp" not in defs
        assert defs["ix_proxy_logs_cost_day"].endswith(
            '(tenant_id, "timestamp") INCLUDE (proxy_type, priced_kind, tool_cost_usd, tool_charge_waived, '
            'llm_estimated_cost_usd, tool_list_currency, tool_list_price, tool_fx_rate)'
        )
        # No second index on the same key.
        same_key = [n for n, d in defs.items() if d.endswith('USING btree (tenant_id, "timestamp")')]
        assert same_key == []

    @pytest.mark.parametrize("table", ["ai_system_runs", "ai_system_run_segments"])
    def test_run_and_segment_spend_defaults_and_kind_object(self, engine, table):
        from sqlalchemy import text

        with engine.connect() as c:
            row = c.execute(text(
                "SELECT column_name, column_default FROM information_schema.columns "
                "WHERE table_name = :t AND column_name IN "
                "('tool_cost_usd','unpriced_tool_call_count','unpriced_by_kind')"
            ), {"t": table}).all()
            check = c.execute(text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = :n"
            ), {"n": f"ck_{table}_unpriced_by_kind"}).scalar()
        defaults = dict(row)
        assert defaults["tool_cost_usd"] in ("0", "'0'::numeric")
        assert defaults["unpriced_tool_call_count"] == "0"
        assert defaults["unpriced_by_kind"].startswith("'{}'")
        assert check == "CHECK ((jsonb_typeof(unpriced_by_kind) = 'object'::text))"

    def test_runs_and_segments_refuse_a_kind_list(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        run = (
            "INSERT INTO ai_system_runs (id, tenant_id, root_task_id, ai_system_id, started_at, "
            "terminal_state, finalized_by, unpriced_by_kind) VALUES (:id,'t1',:id,'sys-1', now(), "
            "'completed', 'sweeper', CAST(:v AS JSONB))"
        )
        segment = (
            "INSERT INTO ai_system_run_segments (id, tenant_id, run_id, root_task_id, root_system_id, "
            "segment_system_id, first_action_at, last_action_at, outcome, unpriced_by_kind) "
            "VALUES (:id,'t1','run-ok','run-ok','sys-1','sys-1', now(), now(), 'answered', "
            "CAST(:v AS JSONB))"
        )
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys-1','t1','sys',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text(run), {"id": "run-ok", "v": '{"resource": 1, "tool": 2}'})
            c.execute(text(segment), {"id": "seg-ok", "v": '{"tool": 2}'})
            for sql, row in ((run, {"id": "run-bad", "v": '["tool"]'}), (segment, {"id": "seg-bad", "v": "2"})):
                with pytest.raises(IntegrityError, match="unpriced_by_kind"):
                    with c.begin_nested():
                        c.execute(text(sql), row)
            spend = c.execute(text(
                "SELECT tool_cost_usd::text, unpriced_tool_call_count FROM ai_system_runs WHERE id = 'run-ok'"
            )).one()
            tx.rollback()
        assert tuple(spend) == ("0.00000000", 0)

    def test_the_roll_up_grain_is_unique_with_nulls_not_distinct(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_ROLLUP_INSERT), _rollup())
            with pytest.raises(IntegrityError, match="uq_cost_rollup_daily_grain"):
                with c.begin_nested():
                    c.execute(text(_ROLLUP_INSERT), _rollup(calls=9, failed=0, cost="9"))
            # Another user (here: a named one beside the NULL one) is another grain.
            c.execute(text(_ROLLUP_INSERT), _rollup(user="u-1"))
            tx.rollback()

    @pytest.mark.parametrize(
        ("over", "refused"),
        [
            ({}, False),
            ({"kind": "model", "provider": "openai", "target": None, "item": None, "tokens": 900}, False),
            ({"kind": "a2a_task"}, False),
            ({"kind": "llm"}, True),
            ({"failed": 4}, True),
            ({"unpriced": 4}, True),
            ({"calls": -1, "failed": 0}, True),
            ({"cost": "-0.01"}, True),
            ({"tokens": 10}, True),
            ({"kind": "model", "unpriced": 1}, True),
            ({"kind": "model", "tokens": -1}, True),
        ],
    )
    def test_the_roll_up_row_rules(self, engine, over, refused):
        assert _refused(engine, _ROLLUP_INSERT, **_rollup(**over)) is refused

    @pytest.mark.parametrize(
        ("count", "at", "last", "refused"),
        [
            (0, None, None, False),
            (12, "2026-11-23T00:20:00Z", "01JDAY", False),
            (12, None, None, True),
            (0, "2026-11-23T00:20:00Z", "01JDAY", True),
            (12, "2026-11-23T00:20:00Z", None, True),
            (12, None, "01JDAY", True),
            (-1, None, None, True),
        ],
    )
    def test_a_closed_day_names_its_last_row_exactly_when_it_read_rows(self, engine, count, at, last, refused):
        insert = (
            "INSERT INTO cost_rollup_days (tenant_id, day, closed_at, row_count, "
            "source_max_created_at, source_max_id) VALUES ('t1', DATE '2026-11-22', now(), :n, :at, :id)"
        )
        assert _refused(engine, insert, n=count, at=at, id=last) is refused

    def test_a_day_closes_once_per_tenant(self, engine):
        insert = (
            "INSERT INTO cost_rollup_days (tenant_id, day, closed_at, row_count) "
            "VALUES ('t1', DATE '2026-11-21', now(), 0)"
        )
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(insert))
            with pytest.raises(IntegrityError, match="pk_cost_rollup_days"):
                c.execute(text(insert))
            tx.rollback()

    def test_the_roll_up_goes_with_its_tenant(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t2','t2','T2',"
                "'a@t2.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(_ROLLUP_INSERT.replace("'t1'", "'t2'")), _rollup())
            c.execute(text(
                "INSERT INTO cost_rollup_days (tenant_id, day, closed_at, row_count) "
                "VALUES ('t2', DATE '2026-11-22', now(), 0)"
            ))
            c.execute(text("DELETE FROM tenants WHERE id = 't2'"))
            left = c.execute(text(
                "SELECT (SELECT count(*) FROM cost_rollup_daily WHERE tenant_id = 't2') + "
                "(SELECT count(*) FROM cost_rollup_days WHERE tenant_id = 't2')"
            )).scalar()
            tx.rollback()
        assert left == 0


@_pg_skip()
class TestFxOnPostgres:
    """The list price on the audit row and in the roll-up, the exchange rates,
    and the retention marker of a closed day."""

    @pytest.mark.parametrize(
        ("row", "refused"),
        [
            (_proxy(cost="0.400451", kind="tool", list_currency="EUR", list_price="0.37", fx_rate="1.0823"), False),
            (_proxy(waived=True, kind="tool", list_currency="JPY", list_price="65", fx_rate="0.0067"), False),
            (_proxy(cost="0", kind="tool"), False),  # the system server's declared-free tool: USD 0 at 1
            (_proxy(unpriced=True, kind="tool"), False),  # an unpriced row has no list price
            (_proxy(), False),  # not priceable
            (_proxy(cost="0.4", kind="tool", list_currency=None, list_price=None, fx_rate=None), True),
            (_proxy(waived=True, kind="tool", list_currency=None, list_price=None, fx_rate=None), True),
            (_proxy(unpriced=True, kind="tool", list_currency="USD", list_price="0", fx_rate="1"), True),
            (_proxy(list_currency="USD", list_price="0", fx_rate="1"), True),
            (_proxy(cost="0.4", kind="tool", fx_rate=None), True),  # not all three
            (_proxy(cost="0.4", kind="tool", list_price=None), True),
            (_proxy(cost="0.4", kind="tool", list_currency=None), True),
            (_proxy(cost="0.4", kind="tool", fx_rate="1.1"), True),  # USD at a rate other than 1
            (_proxy(cost="0.4", kind="tool", list_currency="eur", fx_rate="1.1"), True),
            (_proxy(cost="0.4", kind="tool", list_currency="EU", fx_rate="1.1"), True),
            (_proxy(cost="0.4", kind="tool", list_currency="EUR", fx_rate="0"), True),
            (_proxy(cost="0.4", kind="tool", list_currency="EUR", fx_rate="-1"), True),
            (_proxy(cost="0.4", kind="tool", list_currency="EUR", list_price="-0.01", fx_rate="1.1"), True),
        ],
        ids=lambda v: "" if isinstance(v, dict) else str(v),
    )
    def test_the_list_price_state(self, engine, row, refused):
        assert _refused(engine, _PROXY_INSERT, **row) is refused

    def test_the_list_price_keeps_its_scale(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_PROXY_INSERT), _proxy(
                cost="0.000041", kind="tool", list_currency="CLF", list_price="0.00000101",
                fx_rate="40.123456789012345678",
            ))
            got = c.execute(text(
                "SELECT tool_list_price::text, tool_fx_rate::text FROM proxy_logs WHERE id = 'pl-x'"
            )).one()
            tx.rollback()
        assert tuple(got) == ("0.00000101", "40.123456789012345678")

    _RATE = (
        "INSERT INTO currency_rates (id, tenant_id, currency, usd_per_unit, effective_at, created_by, source) "
        "VALUES (:id, 't1', :cur, :rate, :at, 'admin', :source)"
    )

    @pytest.mark.parametrize(
        ("cur", "rate", "source", "refused"),
        [
            ("EUR", "1.0823", None, False),
            ("JPY", "0.000000000000000001", "ECB", False),
            ("USD", "1", None, True),
            ("eur", "1.1", None, True),
            ("EURO", "1.1", None, True),
            ("EU", "1.1", None, True),
            ("EUR", "0", None, True),
            ("EUR", "-1.1", None, True),
            ("EUR", "1.1", "", True),
        ],
    )
    def test_a_rate(self, engine, cur, rate, source, refused):
        assert _refused(
            engine, self._RATE, id="r-x", cur=cur, rate=rate, at="2026-11-23T10:00:00Z", source=source,
        ) is refused

    def test_a_currency_has_one_rate_per_instant_and_keeps_its_history(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self._RATE), dict(id="r-1", cur="EUR", rate="1.08", at="2026-11-23T10:00:00Z", source=None))
            c.execute(text(self._RATE), dict(id="r-2", cur="EUR", rate="1.09", at="2026-11-23T11:00:00Z", source=None))
            with pytest.raises(IntegrityError, match="uq_currency_rates_effective"):
                with c.begin_nested():
                    c.execute(text(self._RATE), dict(
                        id="r-3", cur="EUR", rate="1.10", at="2026-11-23T11:00:00Z", source=None,
                    ))
            kept = c.execute(text("SELECT count(*) FROM currency_rates WHERE currency = 'EUR'")).scalar()
            value = c.execute(text("SELECT usd_per_unit::text FROM currency_rates WHERE id = 'r-1'")).scalar()
            tx.rollback()
        assert kept == 2
        assert value == "1.080000000000000000"

    @pytest.mark.parametrize(
        ("over", "refused"),
        [
            ({"currency": "EUR", "unit": "0.37", "rate": "1.0823"}, False),
            ({"currency": "USD", "unit": "0.4", "rate": "1"}, False),
            ({"currency": "USD", "unit": "0.4", "rate": "1.0823"}, True),
            ({"currency": "EUR", "unit": None, "rate": "1.0823"}, True),
            ({"currency": None, "unit": "0.37", "rate": "1.0823"}, True),
            ({"currency": "EUR", "unit": "0.37", "rate": None}, True),
            ({"currency": "EUR", "unit": "-1", "rate": "1.0823"}, True),
            ({"currency": "EUR", "unit": "0.37", "rate": "0"}, True),
            ({"currency": "eur", "unit": "0.37", "rate": "1.0823"}, True),
            ({"kind": "model", "provider": "openai", "target": None, "item": None, "tokens": 9,
              "currency": "USD", "unit": "0", "rate": "1"}, True),
        ],
    )
    def test_the_roll_up_list_price(self, engine, over, refused):
        insert = _ROLLUP_INSERT.replace(
            "user_id, calls,", "user_id, list_currency, list_unit_price, fx_rate, calls,"
        ).replace(":user, :calls,", ":user, :currency, :unit, :rate, :calls,")
        row = _rollup(**{k: v for k, v in over.items() if k not in ("currency", "unit", "rate")})
        row.update(currency=over.get("currency"), unit=over.get("unit"), rate=over.get("rate"))
        assert _refused(engine, insert, **row) is refused

    def test_two_list_prices_are_two_grains(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        insert = _ROLLUP_INSERT.replace(
            "user_id, calls,", "user_id, list_currency, list_unit_price, fx_rate, calls,"
        ).replace(":user, :calls,", ":user, :currency, :unit, :rate, :calls,")
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(insert), {**_rollup(), "currency": "EUR", "unit": "0.37", "rate": "1.08"})
            c.execute(text(insert), {**_rollup(), "currency": "EUR", "unit": "0.37", "rate": "1.09"})
            with pytest.raises(IntegrityError, match="uq_cost_rollup_daily_grain"):
                with c.begin_nested():
                    c.execute(text(insert), {**_rollup(), "currency": "EUR", "unit": "0.37", "rate": "1.09"})
            tx.rollback()

    @pytest.mark.parametrize(
        ("count", "pruned_rows", "before", "refused"),
        [
            (12, 0, None, False),
            (12, 5, "2026-11-22T13:30:00Z", False),
            (12, 12, "2026-11-23T00:00:00Z", False),  # the whole day: at most its end
            (12, 13, "2026-11-22T13:30:00Z", True),  # more than the roll-up read
            (12, 5, None, True),
            (12, 0, "2026-11-22T13:30:00Z", True),
            (12, -1, None, True),
            (12, 5, "2026-11-22T00:00:00Z", True),  # the day's start: nothing before it
            (12, 5, "2026-11-23T00:00:01Z", True),  # after the day
            (12, 5, "2026-11-21T13:00:00Z", True),
        ],
    )
    def test_the_pruned_marker(self, engine, count, pruned_rows, before, refused):
        insert = (
            "INSERT INTO cost_rollup_days (tenant_id, day, closed_at, row_count, source_max_created_at, "
            "source_max_id, pruned_before, pruned_rows) VALUES ('t1', DATE '2026-11-22', now(), :n, "
            "'2026-11-23T00:20:00Z', '01JDAY', :before, :pruned)"
        )
        assert _refused(engine, insert, n=count, before=before, pruned=pruned_rows) is refused

    def test_a_closed_day_has_pruned_nothing_by_default(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO cost_rollup_days (tenant_id, day, closed_at, row_count) "
                "VALUES ('t1', DATE '2026-11-20', now(), 0)"
            ))
            got = c.execute(text(
                "SELECT pruned_before, pruned_rows FROM cost_rollup_days WHERE day = DATE '2026-11-20'"
            )).one()
            tx.rollback()
        assert tuple(got) == (None, 0)

    def test_rates_go_with_their_tenant(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t3','t3','T3',"
                "'a@t3.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(self._RATE.replace("'t1'", "'t3'")), dict(
                id="r-t3", cur="EUR", rate="1.08", at="2026-11-23T10:00:00Z", source=None,
            ))
            c.execute(text("DELETE FROM tenants WHERE id = 't3'"))
            left = c.execute(text("SELECT count(*) FROM currency_rates WHERE tenant_id = 't3'")).scalar()
            tx.rollback()
        assert left == 0
