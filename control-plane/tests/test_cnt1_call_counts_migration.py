# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The mark of a counted call and the table of the counters are added and nothing
else is touched, so that the release before runs on the changed schema. That
the revision and the models build one schema is proved by
`test_alembic_head_is_the_models_schema.py`.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REVISION = "cnt1_call_counts"
PREVIOUS = "shr1_outbound_hosts"


def test_it_follows_the_last_revision_and_only_adds(monkeypatch):
    (path,) = (ROOT / "alembic" / "versions").glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    calls = []

    class Op:
        def __getattr__(self, name):
            return lambda *args, **kwargs: calls.append((name, args))

    monkeypatch.setattr(module, "op", Op())
    module.upgrade()
    assert [name for name, _args in calls] == ["add_column", "add_column", "create_index", "create_table"]
    for _name, (table, column) in calls[:2]:
        assert table == "proxy_logs" and column.nullable is True
        assert column.server_default is None and column.default is None


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_and_the_release_before_goes_on_writing():
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    tenant = ("INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, is_trial, suspended, features, settings) "
              "VALUES ('t', 't', 't', 't@t.example', true, false, false, false, '{}', '{}')")
    log = ("INSERT INTO proxy_logs (id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint, success) "
           "VALUES (:id, 't', now(), 'llm', 's', 'POST', '/v1/messages', true)")
    for url in throwaway_pg_database("call_counts"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def rows():
            with engine.connect() as c:
                return [dict(r._mapping) for r in c.execute(text("SELECT * FROM proxy_logs ORDER BY id"))]

        try:
            alembic("upgrade", PREVIOUS)
            with engine.begin() as c:
                c.execute(text(tenant))
                for i in range(20):
                    c.execute(text(log), {"id": f"l-{i:02d}"})
            before = rows()
            alembic("upgrade", REVISION)
            after = rows()
            assert all((r.pop("plan_count"), r.pop("plan_counted_at")) == (None, None) for r in after) and after == before
            with engine.begin() as c:
                c.execute(text(log), {"id": "l-old-release"})
            alembic("downgrade", PREVIOUS)
            assert len(rows()) == 21 and rows()[0].keys() == before[0].keys()
        finally:
            engine.dispose()
