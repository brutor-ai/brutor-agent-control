# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The replay data lifecycle and change previews, in the schema.

* `a011_replay_data_lifecycle`: a case states when its source request was
  made and who made it (pseudonymously); a suite records the cases removed
  from it and whether it is stale.
* `a012_change_previews`: a change preview is a table of its own, and a
  replay run names exactly one closure: a contract, or one side of a
  preview. Deleting a preview deletes its runs.

`tests/test_alembic_head_is_the_models_schema.py` proves the revisions and
the models build the same schema; the Postgres class applies them, their
downgrade and them again on a fresh database and probes each rule.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def _revision(name: str):
    (path,) = VERSIONS.glob(f"*_{name}.py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path


class TestRevisions:
    def test_the_chain(self):
        lifecycle, _ = _revision("a011_replay_data_lifecycle")
        previews, _ = _revision("a012_change_previews")
        assert (lifecycle.revision, lifecycle.down_revision) == (
            "a011_replay_data_lifecycle", "a010_replay_run_contract")
        assert (previews.revision, previews.down_revision) == ("a012_change_previews", "a011_replay_data_lifecycle")

    def test_the_chain_stays_linear_after_it(self):
        after = [p for p in VERSIONS.glob("*.py")
                 if 'down_revision: Union[str, None] = "a012_change_previews"' in p.read_text()]
        # One chain: at most one revision follows it (tests/test_alembic_single_head.py
        # holds the one head).
        assert len(after) <= 1, after

    def test_each_downgrade_undoes_its_upgrade(self):
        for name, ups, downs in (
            ("a011_replay_data_lifecycle", ("add_column",), ("drop_column",)),
            ("a012_change_previews", ("create_table", "create_check_constraint", "create_foreign_key"),
             ("drop_table", "drop_constraint", "nullable=False")),
        ):
            up, down = _revision(name)[1].read_text().split("def downgrade", 1)
            for word in ups:
                assert word in up, (name, word)
            for word in downs:
                assert word in down, (name, word)


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("change_previews_migration"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target],
                                  cwd=root, env=env, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", "a010_replay_run_contract")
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
                "VALUES ('sys','t1','sys',0,true,true,false,'AI_SYSTEM','proposed')"
            ))
            c.execute(text(
                "INSERT INTO ai_system_contracts (id, tenant_id, ai_system_id, version, "
                "contract_hash, resolved_closure) VALUES ('ctr-1','t1','sys',1,'sha256:x','{}')"
            ))
            c.execute(text(
                "INSERT INTO ai_system_change_previews (id, tenant_id, ai_system_id, changes, "
                "base_closure, base_hash, draft_closure, draft_hash, expires_at) VALUES "
                "('cpv-1','t1','sys','[]','{}','a','{}','b', now() + interval '1 day')"
            ))
            c.execute(text(
                "INSERT INTO ai_system_replay_suites (id, tenant_id, ai_system_id, name) "
                "VALUES ('suite-1','t1','sys','prod')"
            ))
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

    RUN = (
        "INSERT INTO ai_system_replay_runs (id, tenant_id, suite_id, ai_system_id, contract_id, "
        "preview_id, preview_side) VALUES ('rr-x','t1','suite-1','sys',:c,:p,:s)"
    )

    def test_a_run_names_exactly_one_closure(self, engine):
        assert not self._refused(engine, self.RUN, c="ctr-1", p=None, s=None)
        assert not self._refused(engine, self.RUN, c=None, p="cpv-1", s="draft")
        assert not self._refused(engine, self.RUN, c=None, p="cpv-1", s="base")
        assert self._refused(engine, self.RUN, c=None, p=None, s=None)
        assert self._refused(engine, self.RUN, c="ctr-1", p="cpv-1", s="draft")
        assert self._refused(engine, self.RUN, c=None, p="cpv-1", s=None)
        assert self._refused(engine, self.RUN, c=None, p="cpv-1", s="live")
        assert self._refused(engine, self.RUN, c="ctr-1", p=None, s="draft")
        assert self._refused(engine, self.RUN, c=None, p="cpv-nope", s="draft")

    def test_a_preview_expires_after_it_is_made(self, engine):
        assert self._refused(
            engine,
            "INSERT INTO ai_system_change_previews (id, tenant_id, ai_system_id, changes, base_closure, "
            "base_hash, draft_closure, draft_hash, created_at, expires_at) VALUES "
            "('cpv-2','t1','sys','[]','{}','a','{}','b', now(), now() - interval '1 second')",
        )

    def test_deleting_a_preview_deletes_its_runs(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self.RUN), {"c": None, "p": "cpv-1", "s": "draft"})
            c.execute(text("DELETE FROM ai_system_change_previews WHERE id = 'cpv-1'"))
            left = c.execute(text("SELECT count(*) FROM ai_system_replay_runs")).scalar()
            tx.rollback()
        assert left == 0

    def test_a_case_states_its_source_and_a_suite_its_removed_cases(self, engine):
        from sqlalchemy import inspect

        inspector = inspect(engine)
        cases = {c["name"] for c in inspector.get_columns("ai_system_replay_cases")}
        suites = {c["name"]: c for c in inspector.get_columns("ai_system_replay_suites")}
        assert {"recorded_at", "request_body_pruned_at", "subject_gateway_user_id", "subject_idp_user_id",
                "subject_id", "subject_email_sha256"} <= cases
        assert {"cases_removed", "stale_since", "stale_reason", "case_set_accepted_at",
                "case_set_accepted_by"} <= set(suites)
        assert suites["cases_removed"]["nullable"] is False
