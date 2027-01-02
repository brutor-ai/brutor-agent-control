# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The columns of a tenant's plan are added and nothing else is touched.

An installation that keeps its data is updated while the release before it
still runs, so the revision may only add: columns that can be NULL, with no
default. `tests/test_alembic_head_is_the_models_schema.py` proves the revision
and the models build the same schema; the Postgres-gated class applies the
revision to a database with rows in it, writes to it as the release before
does, and takes it back.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "cld1_plan_features"
PREVIOUS = "rgc1_drop_unread_rg_columns"
ADDED = {("tenants", "plan_features"), ("tenants", "plan_features_seeded"), ("edition_marker", "cloud_mode_at")}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_last_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    assert len(module.revision) <= 32


def test_it_only_adds_columns_that_may_be_null(monkeypatch):
    module = _revision()
    calls = []

    class Op:
        def __getattr__(self, name):
            return lambda *args, **kwargs: calls.append((name, args, kwargs))

    monkeypatch.setattr(module, "op", Op())
    module.upgrade()
    assert {name for name, _args, _kwargs in calls} == {"add_column"}
    assert {(args[0], args[1].name) for _name, args, _kwargs in calls} == ADDED
    for _name, args, _kwargs in calls:
        assert args[1].nullable is True and args[1].server_default is None and args[1].default is None


_TENANT = (
    "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, is_trial, "
    "suspended, features, settings) VALUES (:id,:id,:id,'a@x.example',true,false,false,false,"
    "'{\"knowledge_base\": false}','{\"kept\": 1}')"
)
_MARKER = (
    "INSERT INTO edition_marker (id, enterprise_first_started_at, enterprise_last_started_at, "
    "enterprise_first_version, enterprise_last_version) VALUES (1, now(), now(), '1', '1')"
)


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("plan_features"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def rows(columns="*"):
            with engine.connect() as c:
                return [dict(r._mapping) for r in c.execute(text(f"SELECT {columns} FROM tenants ORDER BY id"))]

        def columns():
            with engine.connect() as c:
                return {tuple(r) for r in c.execute(text(
                    "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'"))}

        try:
            alembic("upgrade", PREVIOUS)
            with engine.begin() as c:
                for i in range(50):
                    c.execute(text(_TENANT), {"id": f"t-{i:02d}"})
                c.execute(text(_MARKER))
            before, columns_before = rows(), columns()
            alembic("upgrade", REVISION)
            assert columns() - columns_before == ADDED and columns_before <= columns()
            after = rows()
            assert all(r.pop("plan_features") is None and r.pop("plan_features_seeded") is None for r in after)
            assert after == before
            # The release before this one, still running, writes and updates.
            with engine.begin() as c:
                c.execute(text(_TENANT), {"id": "t-old-release"})
                c.execute(text("UPDATE edition_marker SET enterprise_last_started_at = now() WHERE id = 1"))
                assert c.execute(text("SELECT cloud_mode_at FROM edition_marker")).scalar() is None
            alembic("downgrade", PREVIOUS)
            assert columns() == columns_before
            assert len(rows()) == 51
        finally:
            engine.dispose()
