# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whose an application of Microsoft Entra is, is one new table and touches
nothing else. The Postgres-gated test applies the revision to a database with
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

REVISION, PREVIOUS = "aud1_cloud_entra_applications", "sup1_support_grants"
_CLAIM = "INSERT INTO cloud_entra_applications (application, tenant_id) VALUES (:application, :tenant)"


def test_it_follows_the_last_revision_and_only_makes_its_table():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("audience"):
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
            # An application is one tenant's; a tenant has any number.
            ask(_CLAIM, application="app-1", tenant="t-01")
            ask(_CLAIM, application="app-2", tenant="t-01")
            for wrong in ({"application": "app-1", "tenant": "t-02"}, {"application": "app-3", "tenant": "t-nobody"}):
                with pytest.raises(IntegrityError):
                    ask(_CLAIM, **wrong)
            # It goes with its tenant.
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT * FROM cloud_entra_applications") == []
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('cloud_entra_applications') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-02'") == [before[2]]
        finally:
            engine.dispose()
