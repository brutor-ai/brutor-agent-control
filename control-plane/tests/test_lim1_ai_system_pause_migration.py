# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The columns of a pause by the plan are added and nothing else is touched, so
that the release before runs on the changed schema. That the revision and the
models build one schema is proved by `test_alembic_head_is_the_models_schema.py`.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "lim1_ai_system_pause"
PREVIOUS = "inv1_admin_invitations"
ADDED = {("resource_groups", "paused_by_plan"), ("resource_groups", "plan_keep_order"), ("video_generation_jobs", "resource_group_id")}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_last_revision_and_only_adds_what_may_be_null(monkeypatch):
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    calls = []

    class Op:
        def __getattr__(self, name):
            return lambda *args, **kwargs: calls.append((name, args, kwargs))

    monkeypatch.setattr(module, "op", Op())
    module.upgrade()
    added = [args for name, args, _kwargs in calls if name == "add_column"]
    assert {(table, column.name) for table, column in added} == ADDED
    assert all(c.nullable is True and c.server_default is None and c.default is None for _table, c in added)
    assert [args[0] for name, args, _kwargs in calls if name != "add_column"] == ["ix_resource_groups_paused_by_plan"]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_and_the_release_before_goes_on_writing():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    root = Path(__file__).resolve().parents[1]
    group = ("INSERT INTO resource_groups (id, tenant_id, name, hierarchy_level, is_active, is_system, inherit_from_parent, version, "
             "created_at, updated_at) VALUES (:id, 't', :id, 0, true, false, false, 1, now(), now())")
    for url in throwaway_pg_database("ai_system_pause"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def rows():
            with engine.connect() as c:
                return [dict(r._mapping) for r in c.execute(text("SELECT * FROM resource_groups ORDER BY id"))]

        try:
            alembic("upgrade", PREVIOUS)
            with engine.begin() as c:
                c.execute(text("INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, is_trial, "
                               "suspended, features, settings) VALUES ('t','t','t','a@x.example',true,false,false,false,'{}','{}')"))
                for i in range(50):
                    c.execute(text(group), {"id": f"g-{i:02d}"})
            before = rows()
            alembic("upgrade", REVISION)
            after = rows()
            assert all(r.pop("paused_by_plan") is None and r.pop("plan_keep_order") is None for r in after)
            assert after == before
            with engine.begin() as c:
                c.execute(text(group), {"id": "g-old-release"})
            alembic("downgrade", PREVIOUS)
            assert len(rows()) == 51 and rows()[0].keys() == before[0].keys()
        finally:
            engine.dispose()
