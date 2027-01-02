# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The invitations are one new table and touch nothing else. The Postgres-gated
test applies the revision to a database with rows, writes to it as the release
before does, and takes it back.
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

REVISION, PREVIOUS = "inv1_admin_invitations", "del1_cloud_job_work"
_INVITE = ("INSERT INTO admin_invitations (id, customer_id, tenant_id, kind, job_id, email, created_at, notices, ended_at, end_reason) "
           "VALUES (:id, 'cust-1', :tenant, :kind, :job, 'a@b.example', now(), '[]', :ended, :why)")


def test_it_follows_the_last_revision_and_only_makes_its_table():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    source = path.read_text(encoding="utf-8")
    assert f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert source.count("op.create_table(") == 1 and "op.add_column" not in source and "op.execute" not in source


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("invitations"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def invite(id_, tenant="t-01", kind="first", job=None, ended=None, why=None):
            ask(_INVITE, id=id_, tenant=tenant, kind=kind, job=job, ended=ended, why=why)

        try:
            alembic("upgrade", PREVIOUS)
            for i in range(5):
                ask(_TENANT, id=f"t-{i:02d}")
            ask(_MARKER)
            before = ask("SELECT * FROM tenants ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM tenants ORDER BY id") == before
            # The release before, still running, writes and deletes.
            ask(_TENANT, id="t-late")
            ask("DELETE FROM tenants WHERE id = 't-00'")
            # One open invitation for a tenant; any number of ended ones.
            invite("inv-1")
            for wrong in ({"id_": "inv-2"}, {"id_": "inv-2", "tenant": "t-02", "kind": "other"},
                          {"id_": "inv-2", "tenant": "t-02", "kind": "recovery"}, {"id_": "inv-2", "tenant": "t-02", "job": "cjob-1"},
                          {"id_": "inv-2", "tenant": "t-02", "ended": "2026-12-25"},
                          {"id_": "inv-2", "tenant": "t-02", "ended": "2026-12-25", "why": "no-reason-of-ours"}):
                with pytest.raises(IntegrityError):
                    invite(**wrong)
            invite("inv-3", ended="2026-12-25", why="replaced")
            invite("inv-4", tenant="t-02", kind="recovery", job="cjob-1")
            # It goes with its tenant.
            ask("DELETE FROM tenants WHERE id = 't-01'")
            assert ask("SELECT id FROM admin_invitations") == [{"id": "inv-4"}]
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT to_regclass('admin_invitations') AS t") == [{"t": None}]
            assert ask("SELECT * FROM tenants WHERE id = 't-02'") == [before[2]]
        finally:
            engine.dispose()
