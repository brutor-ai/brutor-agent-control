# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A replay run names the contract it evaluates, in the schema.

* `ai_system_replay_runs.contract_id` is required and refers to a contract;
  deleting the contract deletes its runs.
* A run that names no contract, or one that does not exist, is deleted by
  the revision: it evaluated the live configuration, not a contract.
* A run has no replay flag and a contract no replay run: replay writes no
  run, and nothing wrote the contract's.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision,
its downgrade and the revision again on a fresh database and probes each
rule with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.ai_system_replay import AISystemReplayRun

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a010_replay_run_contract"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_keyring(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (
            REVISION, "a009_keyring"
        )

    def test_its_downgrade_undoes_the_constraint_the_key_and_the_index(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("create_foreign_key", "create_index", "nullable=False", "drop_column"):
            assert name in up, name
        for name in ("drop_constraint", "drop_index", "nullable=True", "add_column"):
            assert name in down, name


class TestModel:
    def test_the_contract_refers_to_a_contract(self):
        # Required unless the run evaluates a preview instead: the one-closure
        # check of `a012_change_previews` (tests/test_a012_change_previews_migration.py).
        column = AISystemReplayRun.__table__.c.contract_id
        (fk,) = column.foreign_keys
        assert fk.target_fullname == "ai_system_contracts.id"
        assert fk.ondelete == "CASCADE"


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("replay_run_contract"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "a009_keyring")
        engine = create_engine(url, future=True)
        # Rows the revision must clear: a run that names no contract, and
        # one that names a contract that does not exist; and one it keeps.
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, "
                "inherit_from_parent, is_active, is_system, group_type, lifecycle_stage) "
                "VALUES ('sys','t1','sys',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text(
                "INSERT INTO ai_system_contracts (id, tenant_id, ai_system_id, version, "
                "contract_hash, resolved_closure) VALUES ('ctr-1','t1','sys',1,'sha256:x','{}')"
            ))
            c.execute(text(
                "INSERT INTO ai_system_replay_suites (id, tenant_id, ai_system_id, name) "
                "VALUES ('suite-1','t1','sys','prod')"
            ))
            for run_id, contract in (("rr-none", None), ("rr-gone", "ctr-gone"), ("rr-ok", "ctr-1")):
                c.execute(
                    text(
                        "INSERT INTO ai_system_replay_runs (id, tenant_id, suite_id, "
                        "ai_system_id, contract_id) VALUES (:id,'t1','suite-1','sys',:c)"
                    ),
                    {"id": run_id, "c": contract},
                )
        alembic("upgrade", "head")
        alembic("downgrade", "a009_keyring")
        alembic("upgrade", "head")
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

    def test_only_the_run_of_a_real_contract_survived(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            ids = [r[0] for r in c.execute(text("SELECT id FROM ai_system_replay_runs ORDER BY id"))]
        assert ids == ["rr-ok"]

    def test_a_run_must_name_a_contract_that_exists(self, engine):
        insert = (
            "INSERT INTO ai_system_replay_runs (id, tenant_id, suite_id, ai_system_id, contract_id) "
            "VALUES ('rr-x','t1','suite-1','sys',:c)"
        )
        assert self._refused(engine, insert, c=None)
        assert self._refused(engine, insert, c="ctr-nope")
        assert not self._refused(engine, insert, c="ctr-1")

    def test_the_columns_of_a_replay_that_sends_traffic_are_gone(self, engine):
        from sqlalchemy import inspect

        inspector = inspect(engine)
        runs = {c["name"] for c in inspector.get_columns("ai_system_runs")}
        contracts = {c["name"] for c in inspector.get_columns("ai_system_contracts")}
        assert "is_" + "replay" not in runs
        assert "replay_run_id" not in contracts

    def test_deleting_the_contract_deletes_its_runs(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text("DELETE FROM ai_system_contracts WHERE id = 'ctr-1'"))
            left = c.execute(text("SELECT count(*) FROM ai_system_replay_runs")).scalar()
            tx.rollback()
        assert left == 0
