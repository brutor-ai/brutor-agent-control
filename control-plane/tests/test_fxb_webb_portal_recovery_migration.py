# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Portal end users' recovery codes, in the schema.

* `end_user_recovery_codes` holds one row per code: a SHA-256, never the
  code; a code is unique per user; the rows go with their user and tenant.
* `end_users.backup_codes` is gone.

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

from app.database.models.end_user import EndUser
from app.database.models.end_user_recovery_code import EndUserRecoveryCode

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_webb_portal_recovery"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_replay_contract(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "fxb_approval_depth")

    def test_its_downgrade_undoes_the_table_and_brings_the_column_back(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("create_table", "create_index", 'drop_column("end_users", "backup_codes")'):
            assert name in up, name
        for name in ("drop_table", "drop_index", "add_column"):
            assert name in down, name


class TestModel:
    def test_the_user_has_no_backup_codes_column(self):
        assert "backup_codes" not in EndUser.__table__.c

    def test_a_code_belongs_to_a_user_and_a_tenant_and_goes_with_them(self):
        table = EndUserRecoveryCode.__table__
        targets = {fk.target_fullname: fk.ondelete for c in table.c for fk in c.foreign_keys}
        assert targets == {"end_users.id": "CASCADE", "tenants.id": "CASCADE"}
        assert table.c.code_sha256.nullable is False and table.c.used_at.nullable is True


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("portal_recovery"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", "fxb_approval_depth")
        alembic("upgrade", "head")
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
        "INSERT INTO end_user_recovery_codes (id, tenant_id, end_user_id, code_sha256) "
        "VALUES (:id, 't1', :user, :sha)"
    )

    def _refused(self, engine, sql: str, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            try:
                c.execute(text(sql), params)
            except IntegrityError:
                tx.rollback()
                return True
            tx.rollback()
            return False

    def test_a_code_is_a_sha256_of_a_user_that_exists(self, engine):
        assert not self._refused(engine, self.INSERT, id="c1", user=7, sha="a" * 64)
        assert self._refused(engine, self.INSERT, id="c1", user=7, sha="not-a-digest")
        assert self._refused(engine, self.INSERT, id="c1", user=8, sha="a" * 64)

    def test_a_code_is_unique_per_user(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self.INSERT), {"id": "c1", "user": 7, "sha": "b" * 64})
            with pytest.raises(IntegrityError):
                c.execute(text(self.INSERT), {"id": "c2", "user": 7, "sha": "b" * 64})
            tx.rollback()

    def test_the_codes_go_with_their_user(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(self.INSERT), {"id": "c1", "user": 7, "sha": "c" * 64})
            c.execute(text("DELETE FROM end_users WHERE id = 7"))
            left = c.execute(text("SELECT count(*) FROM end_user_recovery_codes")).scalar()
            tx.rollback()
        assert left == 0

    def test_the_backup_codes_column_is_gone(self, engine):
        from sqlalchemy import inspect

        assert "backup_codes" not in {c["name"] for c in inspect(engine).get_columns("end_users")}
