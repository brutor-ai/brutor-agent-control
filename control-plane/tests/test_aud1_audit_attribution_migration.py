# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of audit attribution: `channel` and `client` on both admin
audit trails.

* It follows `rcv1_received_partner_card` (the release's head, which the CLI chain follows).
* `channel` is NOT NULL and the database accepts the five channels and
  `unrecorded`; the rows an earlier release wrote (an installation of
  0.11.33 upgraded with its data) get `unrecorded`.
* `client` is at most 128 characters of a product token and its comment.
* Both are indexed for the trail's filters and facets.
* Its downgrade removes both, and the upgrade runs again.
"""

from __future__ import annotations

import importlib.util
import os
from contextlib import contextmanager
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "aud1_audit_attribution"
PREVIOUS = "rcv1_received_partner_card"
TABLES = ("tenant_admin_audit_logs", "system_admin_audit_logs")
INDEXES = {
    "tenant_admin_audit_logs": {"ix_tenant_admin_audit_logs_tenant_channel", "ix_tenant_admin_audit_logs_tenant_client"},
    "system_admin_audit_logs": {"ix_system_admin_audit_logs_channel", "ix_system_admin_audit_logs_client"},
}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_releases_head_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)


def test_its_channels_are_the_codes():
    from app.core.audit_attribution import CHANNELS, CLIENT_PATTERN, MAX_CLIENT_LEN, RECORDED_CHANNELS, Channel

    module = _revision()
    assert set(module.CHANNELS) == RECORDED_CHANNELS
    assert module.UNRECORDED == Channel.UNRECORDED.value
    assert {*module.CHANNELS, module.UNRECORDED} == CHANNELS
    assert module.MAX_CLIENT_LEN == MAX_CLIENT_LEN
    assert module.CLIENT_PATTERN == CLIENT_PATTERN


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("audit_attribution_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", PREVIOUS)
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
                "is_trial, suspended, features, settings) VALUES ('t1','t1','T1','a@t1.example',true,false,"
                "false,false,'{}','{}')"))
            # Rows of the release before: the trails as an installation of
            # 0.11.33 holds them, without the two columns.
            for table in TABLES:
                tenant = ", tenant_id" if table == "tenant_admin_audit_logs" else ""
                value = ", 't1'" if table == "tenant_admin_audit_logs" else ""
                c.execute(text(
                    f"INSERT INTO {table} (id{tenant}, action, success, timestamp) "
                    f"VALUES ('before-{table}'{value}, 'probe', true, now())"))
        alembic("upgrade", REVISION)
        yield engine, alembic
        engine.dispose()


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@contextmanager
def _rolled_back(engine):
    """A connection whose rows go when it closes: the revision migrates no data, so the
    downgrade and upgrade test finds the audit trails as an installation starts them, empty."""
    with engine.connect() as c:
        tx = c.begin()
        try:
            yield c
        finally:
            tx.rollback()


def _insert(c, table, channel, client=None):
    from sqlalchemy import text

    tenant = ", tenant_id" if table == "tenant_admin_audit_logs" else ""
    tenant_value = ", 't1'" if table == "tenant_admin_audit_logs" else ""
    c.execute(text(
        f"INSERT INTO {table} (id{tenant}, action, success, timestamp, channel, client) "
        f"VALUES (gen_random_uuid()::text{tenant_value}, 'probe', true, now(), :ch, :cl)"),
        {"ch": channel, "cl": client})


@pg
class TestOnPostgres:
    @pytest.mark.parametrize("table", TABLES)
    def test_the_columns_and_indexes_exist(self, engine, table):
        from sqlalchemy import text

        e, _ = engine
        with e.connect() as c:
            cols = {r[0]: r for r in c.execute(text(
                "SELECT column_name, is_nullable, character_maximum_length FROM information_schema.columns "
                "WHERE table_name = :t AND column_name IN ('channel', 'client')"), {"t": table})}
            indexes = set(c.execute(text("SELECT indexname FROM pg_indexes WHERE tablename = :t"),
                                    {"t": table}).scalars())
        assert cols["channel"][1] == "NO"
        assert cols["client"][1] == "YES" and cols["client"][2] == 128
        assert INDEXES[table] <= indexes

    @pytest.mark.parametrize("table", TABLES)
    def test_the_rows_written_before_are_unrecorded(self, engine, table):
        from sqlalchemy import text

        e, _ = engine
        with e.connect() as c:
            channel = c.execute(text(f"SELECT channel, client FROM {table} WHERE id = :id"),
                                {"id": f"before-{table}"}).one()
        assert tuple(channel) == ("unrecorded", None)

    @pytest.mark.parametrize("table", TABLES)
    def test_the_database_accepts_the_channels_only(self, engine, table):
        from sqlalchemy.exc import IntegrityError

        e, _ = engine
        with _rolled_back(e) as c:
            for channel in ("console", "cli", "api_token", "service_account", "system", "unrecorded"):
                _insert(c, table, channel, "brutor/0.12.0")
        for bad in ("root", "", "Console"):
            with pytest.raises(IntegrityError):
                with e.begin() as c:
                    _insert(c, table, bad)
        with pytest.raises(IntegrityError):
            with e.begin() as c:
                _insert(c, table, None)

    @pytest.mark.parametrize("table", TABLES)
    def test_the_database_holds_the_client_rule(self, engine, table):
        from sqlalchemy.exc import DataError, IntegrityError

        e, _ = engine
        with _rolled_back(e) as c:
            _insert(c, table, "cli", "brutor/0.12.0 (darwin-arm64; agent=claude-code)")
            _insert(c, table, "cli", None)
        for bad in ("two  spaces", " lead", "quote\"", "<b>", "x" * 129, "tab\tx"):
            with pytest.raises((IntegrityError, DataError)):
                with e.begin() as c:
                    _insert(c, table, "cli", bad)

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import text

        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        with e.connect() as c:
            for table in TABLES:
                cols = set(c.execute(text("SELECT column_name FROM information_schema.columns "
                                          "WHERE table_name = :t"), {"t": table}).scalars())
                assert not {"channel", "client"} & cols
        alembic("upgrade", REVISION)
