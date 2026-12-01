# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent identity tombstones: the revision after the identity presets, and the model.

A deleted agent identity keeps its row (`status` `deleted`, `deleted_at`,
`deleted_by`), so the unique name and workload subject are unique only among
the identities that are not deleted, and `deleted_at` is set exactly when the
status is `deleted`. The Postgres-gated class applies the revision and its
downgrade on a fresh database and probes the constraint and the two indexes.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest
from sqlalchemy import CheckConstraint, DateTime, Index, String

from app.database.models.agent_identity import AGENT_STATUSES, AgentIdentity

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a005_agent_identity_tombstones"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob("*_a005_agent_identity_tombstones.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _index(name: str) -> Index:
    (index,) = [i for i in AgentIdentity.__table__.indexes if i.name == name]
    return index


class TestRevision:
    def test_it_follows_the_identity_presets(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "a004_skill_source_credentials")

    def test_the_chain_stays_linear_after_it(self):
        followers = [p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()]
        assert len(followers) <= 1, followers

    def test_it_adds_and_drops_the_columns_the_constraint_and_the_indexes(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("deleted_at", "deleted_by", "ck_agent_identities_deleted",
                     "uix_agent_identities_tenant_name", "uix_agent_identities_idp_subject"):
            assert name in up and name in down, name
        assert 'postgresql_where=sa.text("deleted_at IS NULL")' in up


class TestModel:
    def test_the_columns(self):
        columns = AgentIdentity.__table__.columns
        assert isinstance(columns["deleted_at"].type, DateTime) and columns["deleted_at"].type.timezone
        assert isinstance(columns["deleted_by"].type, String) and columns["deleted_by"].type.length == 255
        assert columns["deleted_at"].nullable and columns["deleted_by"].nullable

    def test_deleted_is_a_status(self):
        assert "deleted" in AGENT_STATUSES

    def test_deleted_at_is_set_exactly_for_a_tombstone(self):
        (check,) = [c for c in AgentIdentity.__table__.constraints
                    if isinstance(c, CheckConstraint) and c.name == "ck_agent_identities_deleted"]
        assert str(check.sqltext) == "(status = 'deleted') = (deleted_at IS NOT NULL)"

    @pytest.mark.parametrize("name, columns", [
        ("uix_agent_identities_tenant_name", ["tenant_id", "name"]),
        ("uix_agent_identities_idp_subject", ["idp_server_id", "idp_subject"]),
    ])
    def test_name_and_subject_are_unique_among_the_identities_not_deleted(self, name, columns):
        index = _index(name)
        assert index.unique and [c.name for c in index.columns] == columns
        assert str(index.dialect_options["postgresql"]["where"]) == "deleted_at IS NULL"


pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)


@pytest.fixture(scope="module")
def migrated():
    """A fresh database at head, reached through the revisions."""
    import subprocess
    import sys
    import textwrap

    from tests.admin_endpoint_harness import throwaway_pg_database

    gen = throwaway_pg_database("a005")
    url = next(gen)
    env = {**os.environ, "DATABASE_URL": url, "ENCRYPTION_KEY": os.environ.get("ENCRYPTION_KEY", "a" * 44 + "=")}

    def alembic(target: str, verb: str = "upgrade") -> None:
        code = f"""
            from app.database import _alembic_config
            from alembic import command
            command.{verb}(_alembic_config(), {target!r})
            print("ALEMBIC_OK")
        """
        proc = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=Path(__file__).resolve().parents[1],
                              env=env, capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0 and "ALEMBIC_OK" in proc.stdout, proc.stderr[-3000:]

    try:
        alembic("head")
        yield url, alembic
    finally:
        gen.close()


@pg
class TestOnPostgres:
    def _engine(self, url):
        from sqlalchemy import create_engine

        return create_engine(url)

    def _seed(self, conn):
        from sqlalchemy import text

        from tests.test_a002_identity_presets_migration import _insert

        if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
            _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})

    def test_a_tombstone_frees_the_name_and_a_live_identity_keeps_it(self, migrated):
        from sqlalchemy import exc, text

        from tests.test_a002_identity_presets_migration import _insert

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._seed(conn)
                _insert(conn, "agent_identities", {"id": "'a-old'", "name": "'bot'", "status": "'deleted'",
                                                   "deleted_at": "now()"})
                _insert(conn, "agent_identities", {"id": "'a-new'", "name": "'bot'"})
            with pytest.raises(exc.IntegrityError, match="uix_agent_identities_tenant_name"):
                with engine.begin() as conn:
                    _insert(conn, "agent_identities", {"id": "'a-twin'", "name": "'bot'"})
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM agent_identities WHERE id IN ('a-old', 'a-new')"))
        finally:
            engine.dispose()

    @pytest.mark.parametrize("values", [
        {"status": "'deleted'"},
        {"status": "'active'", "deleted_at": "now()"},
    ])
    def test_deleted_at_goes_with_the_deleted_status(self, migrated, values):
        from sqlalchemy import exc

        from tests.test_a002_identity_presets_migration import _insert

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._seed(conn)
            with pytest.raises(exc.IntegrityError, match="ck_agent_identities_deleted"):
                with engine.begin() as conn:
                    _insert(conn, "agent_identities", {"id": "'a-probe'", "name": "'probe'", **values})
        finally:
            engine.dispose()

    def test_the_revision_downgrades_and_upgrades_again(self, migrated):
        from sqlalchemy import inspect

        url, alembic = migrated
        alembic("a004_skill_source_credentials", "downgrade")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert "deleted_at" not in {c["name"] for c in insp.get_columns("agent_identities")}
            assert "uix_agent_identities_tenant_name" in {c["name"] for c in insp.get_unique_constraints("agent_identities")}
        finally:
            engine.dispose()
        alembic("head")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert "deleted_at" in {c["name"] for c in insp.get_columns("agent_identities")}
            assert "uix_agent_identities_tenant_name" in {i["name"] for i in insp.get_indexes("agent_identities")}
        finally:
            engine.dispose()
