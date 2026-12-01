# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The hook coverage of each run segment in the schema.

* `hook_run_coverage`: one row per run segment (tenant, run, AI System),
  claimed as `checking` and finished as `checked` with its result. A
  claimed row holds no result; a checked row holds all of it.
* The gaps are an object keyed by the closed list of gap kinds; the hash is
  SHA-256 hex; the mode is one of the four runtime hook modes; the algorithm
  is `coverage/<n>`.
* It is an Enterprise-only table: both edition guards list it, and a reset
  deletes its rows.

The Postgres-gated class applies the revision's own `upgrade()` to a
database holding only the tenants it refers to, probes each rule with rows
it must accept or refuse, then downgrades it and applies it again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models import hook_run_coverage as model
from app.database.models.hook_run_coverage import COVERAGE_GAP_KINDS, HookRunCoverage

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "pde_02_hook_coverage"
PREVIOUS = "pde_01_runtime_hooks_holds"
HASH = "0" * 64


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_runtime_hooks_holds(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32  # alembic_version.version_num

    def test_no_other_revision_follows_the_same_parent(self):
        """One child of the parent: the chain stays single-headed."""
        children = [
            p.name
            for p in VERSIONS.glob("*.py")
            if f'down_revision: Union[str, None] = "{PREVIOUS}"' in p.read_text()
        ]
        assert children == [_revision_path().name]

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_its_checks_are_the_models(self):
        """The revision spells its CHECKs; the model builds its own from its
        constants. Both are the same text."""
        module = _revision()
        for name in ("CK_STATUS", "CK_MODE", "CK_RESULT", "CK_GAPS", "CK_FACTS", "CK_HASH", "CK_ALGORITHM"):
            assert getattr(module, name) == getattr(model, name), name
        assert module._GAP_KINDS == COVERAGE_GAP_KINDS
        table = HookRunCoverage.__table__
        model_checks = {c.name: str(c.sqltext) for c in table.constraints if c.__class__.__name__ == "CheckConstraint"}
        assert model_checks == {
            "ck_hook_run_coverage_status": module.CK_STATUS,
            "ck_hook_run_coverage_mode": module.CK_MODE,
            "ck_hook_run_coverage_result": module.CK_RESULT,
            "ck_hook_run_coverage_gaps": module.CK_GAPS,
            "ck_hook_run_coverage_facts": module.CK_FACTS,
            "ck_hook_run_coverage_hash": module.CK_HASH,
            "ck_hook_run_coverage_algorithm": module.CK_ALGORITHM,
        }

    def test_the_gap_kinds_are_the_gateways(self):
        """The gateway's closed list is the same, in the same order."""
        core = Path(__file__).resolve().parents[2] / "core-gateway" / "enterprise" / "src" / "runtime_hooks" / "coverage.rs"
        if not core.exists():
            pytest.skip("the gateway source is not beside this package")
        text = core.read_text()
        start = text.index("pub const GAP_KINDS")
        body = text[start : text.index("];", start)]
        assert tuple(s.split('"')[1] for s in body.split("\n") if '"' in s) == COVERAGE_GAP_KINDS

    def test_its_downgrade_drops_what_it_created(self):
        text = _revision_path().read_text()
        down = text[text.index("def downgrade") :]
        assert down.index('drop_index("ix_hook_run_coverage_system"') < down.index('drop_table("hook_run_coverage")')

    def test_the_model_columns_and_keys(self):
        table = HookRunCoverage.__table__
        assert [c.name for c in table.columns] == [
            "id", "tenant_id", "ai_system_id", "root_task_id", "mode", "status", "run_ended_at",
            "checked_at", "facts", "gaps", "inputs_hash", "algorithm", "created_at",
        ]
        (fk,) = table.c.tenant_id.foreign_keys
        assert fk.target_fullname == "tenants.id" and fk.ondelete == "CASCADE"
        (unique,) = [c for c in table.constraints if c.__class__.__name__ == "UniqueConstraint"]
        assert [c.name for c in unique.columns] == ["tenant_id", "root_task_id", "ai_system_id"]
        (index,) = table.indexes
        assert index.name == "ix_hook_run_coverage_system"
        assert [c.name for c in index.columns] == ["tenant_id", "ai_system_id", "run_ended_at"]
        nullable = {c.name for c in table.columns if c.nullable}
        assert nullable == {"checked_at", "facts", "gaps", "inputs_hash"}

    def test_every_column_has_its_comment(self):
        text = _revision_path().read_text()
        for column in HookRunCoverage.__table__.columns:
            if column.name == "created_at":
                continue
            assert column.comment, column.name
            assert column.comment in text, column.name

    @pytest.mark.parametrize(
        "field,value",
        [
            ("mode", "audit"),
            ("status", "done"),
            ("gaps", {"made_up": 1}),
            ("gaps", {"sequence_gap": 0}),
            ("gaps", {"sequence_gap": -1}),
            ("gaps", {"sequence_gap": True}),
            ("gaps", {"unhooked_tool_call": "unknown"}),
            ("gaps", ["sequence_gap"]),
        ],
    )
    def test_the_model_refuses(self, field, value):
        with pytest.raises(ValueError):
            HookRunCoverage(**{field: value})

    def test_the_model_accepts_a_result(self):
        row = HookRunCoverage(
            mode="required", status="checked",
            gaps={"sequence_gap": 2, "unhooked_tool_call": "not_measured"},
        )
        assert row.gaps["sequence_gap"] == 2

    def test_it_is_an_enterprise_only_table_of_runtime_hooks(self):
        from app.composition.edition import ENTERPRISE_ONLY_TABLES, RUNTIME_HOOKS

        assert "hook_run_coverage" in ENTERPRISE_ONLY_TABLES[RUNTIME_HOOKS]
        gateway = (Path(__file__).resolve().parents[2] / "core-gateway" / "src" / "services" / "edition_guard.rs")
        if gateway.exists():
            assert '("hook_run_coverage", "runtime_hooks")' in gateway.read_text()


@pytest.fixture(scope="module")
def engine():
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("hook_coverage"):
        engine = create_engine(url, future=True)
        module = _revision()

        def run(step):
            with engine.begin() as c:
                ctx = MigrationContext.configure(c)
                with Operations.context(ctx):
                    step()

        with engine.begin() as c:
            c.execute(text("CREATE TABLE tenants (id VARCHAR(255) PRIMARY KEY)"))
            c.execute(text("INSERT INTO tenants (id) VALUES ('t1'), ('t2')"))
        run(module.upgrade)
        run(module.downgrade)
        engine.after_downgrade = set(inspect(engine).get_table_names())
        run(module.upgrade)
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    _ROW = (
        "INSERT INTO hook_run_coverage (id, tenant_id, ai_system_id, root_task_id, mode, status, run_ended_at, "
        "checked_at, facts, gaps, inputs_hash, algorithm) VALUES (:id, :tenant, 'sys-1', :root, :mode, :status, "
        "now(), :checked_at, CAST(:facts AS jsonb), CAST(:gaps AS jsonb), :hash, :algorithm)"
    )

    def _refused(self, engine, **over) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        params = {
            "id": "cov-1", "tenant": "t1", "root": "root-1", "mode": "enforce", "status": "checked",
            "checked_at": "2026-11-23T00:00:00Z", "facts": '{"gateway_steps": 3}',
            "gaps": '{"sequence_gap": 1}', "hash": HASH, "algorithm": "coverage/1",
        }
        params.update(over)
        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(self._ROW), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_the_downgrade_removed_the_table(self, engine):
        assert "hook_run_coverage" not in engine.after_downgrade

    _CLAIM = {"checked_at": None, "facts": None, "gaps": None, "hash": None, "status": "checking"}

    @pytest.mark.parametrize(
        "over,refused",
        [
            ({}, False),
            ({"gaps": "{}"}, False),
            ({"gaps": '{"unhooked_tool_call": "not_measured", "delegate_not_hooked": 2}'}, False),
            ({"mode": "required"}, False),
            ({"mode": "off"}, False),
            (_CLAIM, False),
            ({"mode": "audit"}, True),
            ({"mode": None}, True),
            ({"status": "done"}, True),
            ({"status": "checking"}, True),  # a claim holds no result
            ({**_CLAIM, "facts": "{}"}, True),
            ({"checked_at": None}, True),  # a checked row holds all of its result
            ({"facts": None}, True),
            ({"gaps": None}, True),
            ({"hash": None}, True),
            ({"gaps": '{"made_up": 1}'}, True),
            ({"gaps": "[]"}, True),
            ({"facts": "[]"}, True),
            ({"hash": "A" * 64}, True),
            ({"hash": "0" * 63}, True),
            ({"algorithm": "coverage/0"}, True),
            ({"algorithm": "cov/1"}, True),
            ({"tenant": "nobody"}, True),
        ],
    )
    def test_the_rules(self, engine, over, refused):
        assert self._refused(engine, **over) is refused

    def test_one_row_per_run_segment(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        params = {
            "tenant": "t1", "mode": "enforce", "status": "checking", "checked_at": None, "facts": None,
            "gaps": None, "hash": None, "algorithm": "coverage/1",
        }
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self._ROW), {**params, "id": "a", "root": "r"})
            # The same run under another AI System (a delegate's segment) or another tenant: rows of their own.
            c.execute(text(self._ROW.replace("'sys-1'", "'sys-2'")), {**params, "id": "b", "root": "r"})
            c.execute(text(self._ROW), {**params, "id": "c", "root": "r", "tenant": "t2"})
            with pytest.raises(IntegrityError):
                with c.begin_nested():
                    c.execute(text(self._ROW), {**params, "id": "d", "root": "r"})
            # The claim: a second replica's insert does nothing.
            got = c.execute(text(
                "INSERT INTO hook_run_coverage (id, tenant_id, ai_system_id, root_task_id, mode, status, "
                "run_ended_at, algorithm) VALUES ('e','t1','sys-1','r','enforce','checking',now(),'coverage/1') "
                "ON CONFLICT (tenant_id, root_task_id, ai_system_id) DO NOTHING RETURNING id"
            )).fetchall()
            assert got == []
            tx.rollback()

    def test_a_tenant_takes_its_rows_with_it(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self._ROW), {
                "id": "x", "tenant": "t2", "root": "r", "mode": "observe", "status": "checking",
                "checked_at": None, "facts": None, "gaps": None, "hash": None, "algorithm": "coverage/1",
            })
            c.execute(text("DELETE FROM tenants WHERE id = 't2'"))
            assert c.execute(text("SELECT count(*) FROM hook_run_coverage")).scalar() == 0
            tx.rollback()

    def test_the_report_index(self, engine):
        from sqlalchemy import inspect

        (index,) = [i for i in inspect(engine).get_indexes("hook_run_coverage") if not i.get("duplicates_constraint")]
        assert index["name"] == "ix_hook_run_coverage_system"
        assert index["column_names"] == ["tenant_id", "ai_system_id", "run_ended_at"]
