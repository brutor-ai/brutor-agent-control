# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Second-factor resets of Portal end users, in the schema.

* `end_user_mfa_resets` holds one row per request and its outcome; a row
  outlives its user (`end_user_id` set to null) and goes with its tenant.
* At most one pending request per user; a status is one of four; a
  completed row has its completion time and only a completed one; a
  cancelled row likewise; the reason is at least ten characters that are
  not spaces.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision,
its downgrade and the revision again on a fresh database and probes each
rule with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.end_user_mfa import EndUserMfaReset

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_webc_portal_mfa_resets"
PREVIOUS = "fxb_webb_portal_recovery"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_portal_recovery_codes(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_its_downgrade_drops_what_it_made(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("create_table", "uix_end_user_mfa_resets_pending", "ix_end_user_mfa_resets_tenant"):
            assert name in up, name
        for name in ("drop_table", "uix_end_user_mfa_resets_pending", "ix_end_user_mfa_resets_tenant"):
            assert name in down, name


class TestModel:
    def test_a_reset_outlives_its_user_and_goes_with_its_tenant(self):
        table = EndUserMfaReset.__table__
        targets = {fk.target_fullname: fk.ondelete for c in table.c for fk in c.foreign_keys}
        assert targets == {"end_users.id": "SET NULL", "tenants.id": "CASCADE"}
        assert table.c.end_user_id.nullable is True
        assert table.c.reason.nullable is False and table.c.target_username.nullable is False


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("fxb_webpm_mfa_resets_migration"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO end_users (id, tenant_id, username, password_hash, is_active, is_verified, "
                "totp_enabled, source) VALUES (7, 't1', 'eve', 'x', true, true, true, 'manual')"
            ))
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    INSERT = (
        "INSERT INTO end_user_mfa_resets (id, tenant_id, end_user_id, target_username, reason, status, "
        "requested_by_principal, requested_by_id, requested_by_name, expires_at, completed_at, cancelled_at) "
        "VALUES (:id, 't1', :user, 'eve', :reason, :status, 'tenant', 'a1', 'alice', now() + interval '1 day', "
        ":completed, :cancelled)"
    )
    WHY = "Lost phone; identity checked."

    def _row(self, **over):
        row = {"id": "r1", "user": 7, "reason": self.WHY, "status": "pending", "completed": None, "cancelled": None}
        row.update(over)
        return row

    def _refused(self, engine, *rows) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                for row in rows:
                    c.execute(text(self.INSERT), row)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_a_well_formed_row_is_accepted(self, engine):
        assert not self._refused(engine, self._row())
        assert not self._refused(engine, self._row(status="completed", completed="2026-11-23T00:00:00Z"))
        assert not self._refused(engine, self._row(status="cancelled", cancelled="2026-11-23T00:00:00Z"))

    def test_each_rule_refuses(self, engine):
        assert self._refused(engine, self._row(status="approved"))
        assert self._refused(engine, self._row(status="completed"))
        assert self._refused(engine, self._row(completed="2026-11-23T00:00:00Z"))
        assert self._refused(engine, self._row(status="cancelled"))
        assert self._refused(engine, self._row(reason="   short   "))
        assert self._refused(engine, self._row(user=8))

    def test_one_pending_request_per_user(self, engine):
        assert self._refused(engine, self._row(), self._row(id="r2"))
        assert not self._refused(
            engine, self._row(), self._row(id="r2", status="completed", completed="2026-11-23T00:00:00Z")
        )

    def test_a_row_outlives_its_user(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self.INSERT), self._row())
            c.execute(text("DELETE FROM end_users WHERE id = 7"))
            left = c.execute(text("SELECT end_user_id, target_username FROM end_user_mfa_resets")).all()
            tx.rollback()
        assert left == [(None, "eve")]
