# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What provisioning a tenant from outside keeps is added and nothing else is
touched: new tables, and two columns that may be NULL. The Postgres-gated test
applies the revision to a database with rows, writes to it as the release
before does, and takes it back. (`tests/test_alembic_head_is_the_models_schema.py`
proves that the revision and the models build the same schema.)
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from tests.test_cld1_plan_features_migration import _MARKER, _TENANT, VERSIONS

REVISION = "cld2_provisioning"
PREVIOUS = "cld1_plan_features"
COLUMNS = {("tenants", "plan_limits"), ("tenants", "cloud_state")}
TABLES = {"cloud_tenants", "tenant_addresses", "cloud_jobs", "cloud_token_uses", "cloud_idempotency_keys", "cloud_usage_days"}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_last_revision_and_only_adds(monkeypatch):
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    calls = []

    class Op:
        def __getattr__(self, name):
            return lambda *args, **kwargs: calls.append((name, args, kwargs))

    monkeypatch.setattr(module, "op", Op())
    module.upgrade()
    assert {name for name, _args, _kwargs in calls} == {"add_column", "create_check_constraint", "create_table", "create_index"}
    assert {args[0] for name, args, _kwargs in calls if name == "create_table"} == TABLES
    added = [args for name, args, _kwargs in calls if name == "add_column"]
    assert {(args[0], args[1].name) for args in added} == COLUMNS
    assert all(args[1].nullable is True and args[1].server_default is None for args in added)
    assert {args[1] for name, args, _kwargs in calls if name == "create_index"} == TABLES
    # No table waits for another transaction's rows: the check is on a new, empty column.
    assert [args[:2] for name, args, _kwargs in calls if name == "create_check_constraint"] == [("ck_tenants_cloud_state", "tenants")]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("provisioning"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def tables():
            return {r["table_name"] for r in ask("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")}

        try:
            alembic("upgrade", PREVIOUS)
            for i in range(50):
                ask(_TENANT, id=f"t-{i:02d}")
            ask(_MARKER)
            before, tables_before = ask("SELECT * FROM tenants ORDER BY id"), tables()
            alembic("upgrade", REVISION)
            assert tables() - tables_before == TABLES
            after = ask("SELECT * FROM tenants ORDER BY id")
            assert all(row.pop("plan_limits") is None and row.pop("cloud_state") is None for row in after)
            assert after == before
            assert all(ask(f"SELECT count(*) AS n FROM {table}") == [{"n": 0}] for table in TABLES)
            # The release before this one, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            ask("DELETE FROM tenants WHERE id = 't-00'")
            # A deleted tenant leaves its customer's record and address, without a tenant.
            ask("INSERT INTO cloud_tenants (customer_id, tenant_id, document, document_sha256, revision, accepted_at, steps) "
                "VALUES ('cust-1', 't-01', '{}', 'x', 1, now(), '[]')")
            ask("INSERT INTO tenant_addresses (name, customer_id, tenant_id, role, fold, fold_version) "
                "VALUES ('acme', 'cust-1', 't-01', 'main', 'acme', 1)")
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT tenant_id FROM cloud_tenants UNION ALL SELECT tenant_id FROM tenant_addresses") == [
                {"tenant_id": None}, {"tenant_id": None}]
            alembic("downgrade", PREVIOUS)
            assert tables() == tables_before
            assert ask("SELECT * FROM tenants WHERE id = 't-05'") == [before[5]]
        finally:
            engine.dispose()
