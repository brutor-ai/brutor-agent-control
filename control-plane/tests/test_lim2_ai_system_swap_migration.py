# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The time of a customer's last swap is added and nothing else is touched, so
that the release before runs on the changed schema. That the revision and the
models build one schema is proved by `test_alembic_head_is_the_models_schema.py`.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REVISION = "lim2_ai_system_swap"
PREVIOUS = "lim1_ai_system_pause"


def test_it_follows_the_last_revision_and_only_adds_what_may_be_null(monkeypatch):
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
    ((name, (table, column)),) = calls
    assert (name, table, column.name) == ("add_column", "cloud_tenants", "ai_systems_swapped_at")
    assert column.nullable is True and column.server_default is None and column.default is None


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_and_the_release_before_goes_on_writing():
    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    customer = ("INSERT INTO cloud_tenants (customer_id, document, document_sha256, revision, accepted_at, steps, created_at) "
                "VALUES (:id, '{}', 'x', 1, now(), '[]', now())")
    for url in throwaway_pg_database("ai_system_swap"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def rows():
            with engine.connect() as c:
                return [dict(r._mapping) for r in c.execute(text("SELECT * FROM cloud_tenants ORDER BY customer_id"))]

        try:
            alembic("upgrade", PREVIOUS)
            with engine.begin() as c:
                for i in range(20):
                    c.execute(text(customer), {"id": f"c-{i:02d}"})
            before = rows()
            alembic("upgrade", REVISION)
            after = rows()
            assert all(r.pop("ai_systems_swapped_at") is None for r in after) and after == before
            with engine.begin() as c:
                c.execute(text(customer), {"id": "c-old-release"})
            alembic("downgrade", PREVIOUS)
            assert len(rows()) == 21 and rows()[0].keys() == before[0].keys()
        finally:
            engine.dispose()
