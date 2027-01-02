# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The whole exports of a tenant are one new table and touch nothing else. The Postgres-gated test applies the revision to a database with
rows, writes to it as the release before does, and takes it back.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.test_cld1_plan_features_migration import _MARKER, _TENANT, VERSIONS

REVISION, PREVIOUS = "exp1_whole_exports", "psk1_admin_passkeys"
_EXPORT = "INSERT INTO whole_exports (id, tenant_id, asked_at) VALUES (:id, :tenant, now())"


def test_it_follows_the_last_revision_and_only_makes_its_table():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("whole_exports"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        try:
            alembic("upgrade", PREVIOUS)
            for i in range(3):
                ask(_TENANT, id=f"t-{i:02d}")
            ask(_MARKER)
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM tenants ORDER BY id") == before
            # The release before, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            ask("DELETE FROM tenants WHERE id = 't-00'")
            # What the release after needs is filled in where it says nothing.
            ask(_EXPORT, id="cjob-1", tenant="t-01")
            (row,) = ask("SELECT permits, notices, downloads, sealed_key, ended_at FROM whole_exports")
            assert row == {"permits": [], "notices": [], "downloads": 0, "sealed_key": None, "ended_at": None}
            ask("UPDATE whole_exports SET sealed_key = 'k'")
            for wrong in (
                "UPDATE whole_exports SET ended_at = now(), ended_by = 'expired'",             # a key that outlives its export
                "UPDATE whole_exports SET sealed_key = NULL, ended_by = 'expired'",            # ended, and nobody knows when
                "UPDATE whole_exports SET sealed_key = NULL, ended_at = now(), ended_by = 'x'",
                "UPDATE whole_exports SET ready_at = now()",                                   # ready, and nobody knows how large
            ):
                with pytest.raises(IntegrityError):
                    ask(wrong)
            with pytest.raises(IntegrityError):
                ask(_EXPORT, id="cjob-2", tenant="t-nobody")
            ask("UPDATE whole_exports SET sealed_key = NULL, ended_at = now(), ended_by = 'expired'")
            # It goes with its tenant.
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT * FROM whole_exports") == []
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('whole_exports') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-02'") == [before[2]]
        finally:
            engine.dispose()
