# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run continuity in the schema.

* `resource_groups.run_continuity` says what run continuity an AI System asks
  for: `optional` (the default), `required_for_protected` or `required`;
  any other value is refused.
* `run_interventions` records whether an abort also held the run's
  principal, which principal, and who restored it and when. One CHECK keeps
  the four columns coherent: a hold names a principal and only a hold does,
  only a hold can be restored, and a restoration names both its time and
  its author. A partial index finds the principals held now.
* `agent_cards.serving_agent_id` names the agent identity that serves the
  card's agent; deleting that identity clears it.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision
to a fresh database, downgrades it one step, applies it again, and probes
each rule with rows it must accept or refuse.
"""

from __future__ import annotations

import importlib.util
import itertools
import os
from pathlib import Path

import pytest

from app.database.models.agent_card import AgentCard
from app.database.models.resource_group import ResourceGroup
from app.database.models.run_intervention import RunIntervention

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a014_run_continuity"
PREVIOUS = "fxb_mcp_jwt_credential_gen"

HOLD_COLUMNS = (
    "hold_principal",
    "held_principal_ref",
    "principal_restored_at",
    "principal_restored_by",
)


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _hold_is_coherent(hold: bool, ref: bool, restored_at: bool, restored_by: bool) -> bool:
    """The hold rule, stated case by case (each argument: is it set?)."""
    if hold != ref:
        return False  # a hold names its principal, and only a hold names one
    if restored_at and not hold:
        return False  # only a hold can be restored
    return restored_at == restored_by  # a restoration has a time and an author


class TestRevision:
    def test_it_follows_the_replay_run_contract(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE resource", "UPDATE run", "UPDATE agent"):
            assert verb not in text, verb

    def test_its_downgrade_reverses_the_upgrade_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        added = [
            "run_continuity", "ck_resource_groups_run_continuity",
            *HOLD_COLUMNS, "ck_run_interventions_hold_principal",
            "ix_run_interventions_held_principal",
            "serving_agent_id", "agent_cards_serving_agent_id_fkey",
            "ix_agent_cards_serving_agent",
        ]
        for name in added:
            assert name in up, name
            assert name in down, name

        def order(body: str) -> list[str]:
            # Each name, quoted, is first mentioned where its step is taken.
            return sorted(added, key=lambda name: body.index(f'"{name}"'))

        assert order(down) == list(reversed(order(up)))


class TestModel:
    def test_run_continuity_defaults_to_optional_and_is_checked(self):
        column = ResourceGroup.__table__.c.run_continuity
        assert column.nullable is False
        assert column.server_default.arg == "optional"
        assert column.comment
        names = {c.name for c in ResourceGroup.__table__.constraints}
        assert "ck_resource_groups_run_continuity" in names

    def test_the_hold_columns(self):
        table = RunIntervention.__table__
        assert table.c.hold_principal.nullable is False
        for name in HOLD_COLUMNS[1:]:
            assert table.c[name].nullable is True, name
        for name in HOLD_COLUMNS:
            assert table.c[name].comment, name
        assert table.c.held_principal_ref.type.length == 512
        assert "ck_run_interventions_hold_principal" in {c.name for c in table.constraints}
        (index,) = [i for i in table.indexes if i.name == "ix_run_interventions_held_principal"]
        assert [c.name for c in index.columns] == ["tenant_id", "held_principal_ref"]
        assert index.dialect_options["postgresql"]["where"] is not None

    def test_to_dict_carries_the_hold(self):
        row = RunIntervention(
            id="ri-1", tenant_id="t1", root_task_id="root-1", reason="stop",
            hold_principal=True, held_principal_ref="agent:agent-1",
        )
        data = row.to_dict()
        assert data["hold_principal"] is True
        assert data["held_principal_ref"] == "agent:agent-1"
        assert data["principal_restored_at"] is None
        assert data["principal_restored_by"] is None

    def test_the_named_hold_cases(self):
        """The rule's cases, written out (the parametrized test covers all 16)."""
        assert _hold_is_coherent(False, False, False, False)  # a plain abort
        assert _hold_is_coherent(True, True, False, False)  # held now
        assert _hold_is_coherent(True, True, True, True)  # held, then restored
        assert not _hold_is_coherent(True, False, False, False)  # a hold with no principal
        assert not _hold_is_coherent(False, True, False, False)  # a principal with no hold
        assert not _hold_is_coherent(False, False, True, True)  # restored, never held
        assert not _hold_is_coherent(True, True, True, False)  # restored by nobody
        assert not _hold_is_coherent(True, True, False, True)  # restored at no time

    def test_the_serving_agent_refers_to_an_identity(self):
        column = AgentCard.__table__.c.serving_agent_id
        assert column.nullable is True
        assert column.comment
        (fk,) = column.foreign_keys
        assert fk.target_fullname == "agent_identities.id"
        assert fk.ondelete == "SET NULL"
        (index,) = [i for i in AgentCard.__table__.indexes if i.name == "ix_agent_cards_serving_agent"]
        assert [c.name for c in index.columns] == ["tenant_id", "serving_agent_id"]

    def test_card_to_dict_carries_the_serving_agent(self):
        card = AgentCard(id="c1", tenant_id="t1", name="c", card_json={}, serving_agent_id="agent-1")
        assert card.to_dict()["serving_agent_id"] == "agent-1"


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("run_continuity"):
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
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('rg-before','t1','before',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
        # Down to the previous revision: the columns go; the rows stay. Then up again: an
        # existing group reads the default.
        alembic("downgrade", PREVIOUS)
        engine.dispose()
        down = inspect(create_engine(url, future=True))
        removed = {
            "resource_groups": {"run_continuity"},
            "run_interventions": set(HOLD_COLUMNS),
            "agent_cards": {"serving_agent_id"},
        }
        left = {
            table: names & {c["name"] for c in down.get_columns(table)}
            for table, names in removed.items()
        }
        down.bind.dispose()
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        engine.left_after_downgrade = left
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _refused(self, engine, sql: str, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_every_column(self, engine):
        assert engine.left_after_downgrade == {
            "resource_groups": set(), "run_interventions": set(), "agent_cards": set(),
        }

    def test_an_existing_group_reads_optional(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            value = c.execute(text(
                "SELECT run_continuity FROM resource_groups WHERE id = 'rg-before'"
            )).scalar()
        assert value == "optional"

    @pytest.mark.parametrize(
        "value,refused",
        [
            ("optional", False),
            ("required_for_protected", False),
            ("required", False),
            ("Required", True),
            ("always", True),
            ("", True),
            (None, True),
        ],
    )
    def test_run_continuity_takes_only_its_three_values(self, engine, value, refused):
        insert = (
            "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
            "inherit_from_parent, is_active, is_system, group_type, run_continuity, lifecycle_stage) "
            "VALUES ('rg-x','t1','x',0,true,true,false,'AI_SYSTEM',:v,'proposed')"
        )
        assert self._refused(engine, insert, v=value) is refused

    @pytest.mark.parametrize(
        "hold,ref,restored_at,restored_by",
        list(itertools.product((False, True), repeat=4)),
        ids=lambda v: "set" if v else "unset",
    )
    def test_the_hold_rule_over_every_combination(self, engine, hold, ref, restored_at, restored_by):
        insert = (
            "INSERT INTO run_interventions (id, tenant_id, root_task_id, reason, "
            "hold_principal, held_principal_ref, principal_restored_at, principal_restored_by) "
            "VALUES ('ri-x','t1','root-x','stop',:hold,:ref,:at,:by)"
        )
        refused = self._refused(
            engine, insert,
            hold=hold,
            ref="agent:agent-1" if ref else None,
            at="2026-11-22T10:00:00Z" if restored_at else None,
            by="admin" if restored_by else None,
        )
        assert refused is not _hold_is_coherent(hold, ref, restored_at, restored_by)

    def test_an_abort_holds_nothing_by_default(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO run_interventions (id, tenant_id, root_task_id, reason) "
                "VALUES ('ri-d','t1','root-d','stop')"
            ))
            hold = c.execute(text(
                "SELECT hold_principal FROM run_interventions WHERE id = 'ri-d'"
            )).scalar()
            tx.rollback()
        assert hold is False

    def test_the_held_principal_index_is_partial(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            definition = c.execute(text(
                "SELECT indexdef FROM pg_indexes WHERE tablename = 'run_interventions' "
                "AND indexname = 'ix_run_interventions_held_principal'"
            )).scalar()
        assert definition is not None
        assert "(tenant_id, held_principal_ref)" in definition
        assert "WHERE (hold_principal AND (principal_restored_at IS NULL))" in definition

    def test_the_serving_agent_must_exist_and_clears_with_it(self, engine):
        from sqlalchemy import text

        insert = (
            "INSERT INTO agent_cards (id, tenant_id, name, card_json, serving_agent_id) "
            "VALUES ('card-x','t1','x','{}',:a)"
        )
        assert self._refused(engine, insert, a="agent-nope")
        assert not self._refused(engine, insert, a=None)
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO agent_identities (id, tenant_id, name) VALUES ('agent-1','t1','a')"
            ))
            c.execute(text(insert), {"a": "agent-1"})
            c.execute(text("DELETE FROM agent_identities WHERE id = 'agent-1'"))
            left = c.execute(text(
                "SELECT serving_agent_id FROM agent_cards WHERE id = 'card-x'"
            )).one()
            tx.rollback()
        assert left == (None,)

    def test_the_serving_agent_index(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            definition = c.execute(text(
                "SELECT indexdef FROM pg_indexes WHERE tablename = 'agent_cards' "
                "AND indexname = 'ix_agent_cards_serving_agent'"
            )).scalar()
        assert definition is not None and "(tenant_id, serving_agent_id)" in definition

    def test_every_new_column_has_its_comment(self, engine):
        from sqlalchemy import inspect

        inspector = inspect(engine)
        for table, names in (
            ("resource_groups", {"run_continuity"}),
            ("run_interventions", set(HOLD_COLUMNS)),
            ("agent_cards", {"serving_agent_id"}),
        ):
            comments = {c["name"]: c.get("comment") for c in inspector.get_columns(table)}
            for name in names:
                assert comments[name], (table, name)
