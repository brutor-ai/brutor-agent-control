# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A new install whose database already holds the MCP Registry's tables.

The Enterprise packages give the MCP Registry the platform database: it keeps
its own tables there (``mcp-registry/migrations/``), created by the registry
itself at its start, outside Alembic. The registry waits for Postgres only, so
on a first start it can create them before the Control Plane's first start
creates the schema (seen on the Enterprise trial package's first run: the
Control Plane refused "The database has 6 tables but no alembic_version
table", and every restart refused again). A database that holds the
registry's tables and nothing else is still a new one; any other table
without Alembic's record is still refused.

Real ``init_database()`` in a subprocess against a scratch Postgres database,
as ``test_fresh_install_schema.py`` does. Skipped unless ``BRUTOR_PG_TESTS=1``.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text

from app.database.registry_tables import MCP_REGISTRY_TABLES
from tests.admin_endpoint_harness import throwaway_pg_database

needs_pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _boot(url: str) -> subprocess.CompletedProcess:
    boot = textwrap.dedent(
        """
        import app.database as db
        import app.database.models  # noqa: F401
        db.init_database()
        print("INIT_OK")
        """
    )
    env = {
        **os.environ,
        "DATABASE_URL": url,
        "ENCRYPTION_KEY": os.environ.get("ENCRYPTION_KEY", "a" * 44 + "="),
        # A private temp dir: `init_database` skips a second pass under the
        # same parent PID (its sibling-worker sentinel lives there).
        "TMPDIR": tempfile.mkdtemp(prefix="beside-registry-"),
    }
    return subprocess.run([sys.executable, "-c", boot], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=600)


def _create(url: str, tables) -> None:
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            for name in tables:
                conn.execute(text(f'CREATE TABLE "{name}" (id integer PRIMARY KEY)'))
    finally:
        engine.dispose()


def _tables(url: str) -> set[str]:
    engine = create_engine(url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


@pytest.fixture
def scratch_url():
    yield from throwaway_pg_database("beside_registry")


@needs_pg
def test_a_database_with_the_registrys_tables_only_is_installed(scratch_url: str) -> None:
    _create(scratch_url, sorted(MCP_REGISTRY_TABLES))
    proc = _boot(scratch_url)
    assert proc.returncode == 0 and "INIT_OK" in proc.stdout, (
        f"stdout:\n{proc.stdout[-3000:]}\n\nstderr:\n{proc.stderr[-3000:]}"
    )
    tables = _tables(scratch_url)
    assert "alembic_version" in tables and "tenants" in tables
    assert MCP_REGISTRY_TABLES <= tables, "the registry's tables are left as they were"


@needs_pg
def test_any_other_table_without_alembic_is_still_refused(scratch_url: str) -> None:
    _create(scratch_url, [*sorted(MCP_REGISTRY_TABLES), "someone_elses_table"])
    proc = _boot(scratch_url)
    assert proc.returncode != 0 and "INIT_OK" not in proc.stdout
    assert "has 1 tables but no alembic_version table" in proc.stdout + proc.stderr, proc.stderr[-3000:]
    assert "tenants" not in _tables(scratch_url), "nothing is created in a refused database"
