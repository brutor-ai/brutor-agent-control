# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A link for a new password, a fourth kind of invitation. The Postgres-gated test
applies the revision to a database with open and ended invitations, writes to it
as the release before does, and takes it back.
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
from tests.test_cld1_plan_features_migration import _TENANT, VERSIONS
from tests.test_inv1_admin_invitations_migration import _INVITE
from tests.test_inv2_colleague_invitations_migration import _COLLEAGUE
from tests.test_inv2_colleague_invitations_migration import REVISION as PREVIOUS

REVISION = "pwl1_password_links"
_PASSWORD = ("INSERT INTO admin_invitations (id, customer_id, tenant_id, kind, email, created_at, notices, ended_at, end_reason, "
             "account_id, invited_by, invited_by_name) VALUES (:id, 'cust-1', :tenant, :kind, 'bob@b.example', now(), '[]', "
             ":ended, :why, :account, :by, 'ada')")


def test_it_follows_the_last_revision_and_changes_no_row():
    (path,) = VERSIONS.glob("*_pwl1_*.py")
    source = path.read_text(encoding="utf-8")
    assert f'revision: str = "{REVISION}"' in source and f'down_revision: Union[str, None] = "{PREVIOUS}"' in source
    assert "op.create_table(" not in source and "op.execute" not in source.partition("def downgrade")[0]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
def test_a_filled_database_keeps_every_row_as_it_was():
    root = Path(__file__).resolve().parents[1]
    for url in throwaway_pg_database("password_links"):
        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root,
                                  env={**os.environ, "DATABASE_URL": url}, capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)

        def ask(sql, **params):
            with engine.begin() as c:
                result = c.execute(text(sql), params)
                return [dict(r._mapping) for r in result] if result.returns_rows else None

        def first(id_, tenant="t-1"):
            ask(_INVITE, id=id_, tenant=tenant, kind="first", job=None, ended=None, why=None)

        def colleague(id_, email="bob@b.example"):
            ask(_COLLEAGUE, id=id_, tenant="t-1", email=email, role="role-1", ended=None, why=None)

        def password(id_, account="admin-2", tenant="t-1", kind="password", by="admin-1", ended=None, why=None):
            ask(_PASSWORD, id=id_, tenant=tenant, kind=kind, account=account, by=by, ended=ended, why=why)

        try:
            alembic("upgrade", PREVIOUS)
            ask(_TENANT, id="t-1")
            ask(_TENANT, id="t-2")
            first("inv-1")
            colleague("inv-2")
            rows = ask("SELECT * FROM admin_invitations ORDER BY id")
            alembic("upgrade", REVISION)
            assert ask("SELECT * FROM admin_invitations ORDER BY id") == [{**row, "account_id": None} for row in rows]
            # The release before writes to it, under the rules it had.
            first("inv-3", tenant="t-2")
            colleague("inv-4", "eve@b.example")
            with pytest.raises(IntegrityError):
                first("inv-5")
            with pytest.raises(IntegrityError):
                colleague("inv-5", "BOB@b.example")
            # Beside them one open link for an account.
            password("inv-6")
            password("inv-7", account="admin-3")
            password("inv-8", ended="2026-12-28", why="replaced")
            for wrong in ({}, {"account": None}, {"account": "admin-4", "by": None}, {"account": "admin-4", "kind": "first", "tenant": "t-3"},
                          {"account": "admin-4", "kind": "recovery"}):
                with pytest.raises(IntegrityError):
                    password("inv-9", **wrong)
            alembic("downgrade", PREVIOUS)
            assert ask("SELECT * FROM admin_invitations WHERE id IN ('inv-1', 'inv-2') ORDER BY id") == rows
            assert ask("SELECT count(*) AS n FROM admin_invitations") == [{"n": 4}]
            with pytest.raises(IntegrityError):
                first("inv-10")
        finally:
            engine.dispose()
