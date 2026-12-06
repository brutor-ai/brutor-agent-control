# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The revision of CLI sessions, the device sign-in and contract separation
of duty.

* It follows `cfg1_config_ownership`.
* Both admin session tables get `kind` (NOT NULL, `console` by default; the
  database accepts the kinds only), `scope`, `client` and `host_label`.
* `admin_device_authorizations`: codes kept as SHA-256 only, one pending
  request per user code, the statuses and the device kinds only.
* `ai_system_contracts` records who minted and who approved, by principal
  and id.
* Its words are the code's; its downgrade removes it all and the upgrade
  runs again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "cli1_cli_sessions_device_sod"
PREVIOUS = "cfg1_config_ownership"
SESSION_TABLES = ("tenant_admin_sessions", "system_admin_sessions")


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_audit_attribution_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)


def test_it_is_the_one_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "alembic"))
    script = ScriptDirectory.from_config(config)
    # One head, with this revision on its chain (the natural keys of models
    # and MCP servers follow it).
    (head,) = script.get_heads()
    assert REVISION in {r.revision for r in script.walk_revisions("base", head)}
    assert script.get_revision("cfg2_model_server_names").down_revision == REVISION


def test_its_words_are_the_codes():
    from app.core.admin_user.session_kinds import KIND_COMMENT, KINDS
    from app.database.models import admin as models
    from app.database.models import admin_device_authorization as device

    module = _revision()
    assert set(module.KINDS) == KINDS
    assert set(module.DEVICE_KINDS) == set(device.DEVICE_KINDS)
    assert set(module.DEVICE_STATUSES) == set(device.STATUSES)
    assert module.KIND_COMMENT == KIND_COMMENT
    assert (module.SCOPE_COMMENT, module.SESSION_CLIENT_COMMENT, module.HOST_LABEL_COMMENT) == (
        models.SCOPE_COMMENT, models.SESSION_CLIENT_COMMENT, models.HOST_LABEL_COMMENT)
    assert module.MAX_HOST_LABEL_LEN == models.MAX_HOST_LABEL_LEN == device.MAX_HOST_LABEL_LEN


def test_the_models_say_what_the_revision_creates():
    from app.database import Base
    import app.database.models  # noqa: F401

    module = _revision()
    for table in SESSION_TABLES:
        columns = Base.metadata.tables[table].columns
        assert {"kind", "scope", "client", "host_label"} <= set(columns.keys())
        assert columns["kind"].nullable is False and columns["kind"].server_default.arg == "console"
    device_table = Base.metadata.tables["admin_device_authorizations"]
    source = (VERSIONS / next(p.name for p in VERSIONS.glob(f"*_{REVISION}.py"))).read_text()
    for column in device_table.columns:
        assert f'"{column.name}"' in source, column.name
    contracts = Base.metadata.tables["ai_system_contracts"].columns
    for column in ("created_by_principal", "created_by_id", "approved_by_principal", "approved_by_id"):
        assert column in contracts and f'"{column}"' in source
    assert module is not None


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("cli_sessions_mig"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=900)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        engine = create_engine(url, future=True)
        yield engine, alembic
        engine.dispose()


pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1",
                        reason="needs Postgres; set BRUTOR_PG_TESTS=1")


@pg
class TestOnPostgres:
    @pytest.mark.parametrize("table", SESSION_TABLES)
    def test_the_kind_is_not_null_console_by_default_and_of_the_kinds_only(self, engine, table):
        from sqlalchemy import text

        e, _ = engine
        with e.connect() as c:
            cols = {r[0]: r for r in c.execute(text(
                "SELECT column_name, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = :t AND column_name IN ('kind', 'scope', 'client', 'host_label')"), {"t": table})}
            checks = set(c.execute(text(
                "SELECT conname FROM pg_constraint WHERE conrelid = CAST(:t AS regclass) AND contype = 'c'"),
                {"t": table}).scalars())
        assert set(cols) == {"kind", "scope", "client", "host_label"}
        assert cols["kind"][1] == "NO" and "console" in cols["kind"][2]
        assert f"ck_{table}_kind" in checks

    def test_one_pending_request_per_user_code(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        e, _ = engine

        def insert(c, rid, device, status="pending"):
            c.execute(text(
                "INSERT INTO admin_device_authorizations (id, device_code_sha256, user_code_sha256, client_kind, "
                "read_only, status, interval_seconds, created_at, expires_at) VALUES (:id, :d, 'u', 'cli', false, "
                ":s, 5, now(), now() + interval '10 minutes')"), {"id": rid, "d": device, "s": status})

        with e.begin() as c:
            insert(c, "r1", "d1")
            insert(c, "r2", "d2", "denied")
        with pytest.raises(IntegrityError):
            with e.begin() as c:
                insert(c, "r3", "d3")
        for bad in ({"status": "maybe"},):
            with pytest.raises(IntegrityError):
                with e.begin() as c:
                    insert(c, "r4", "d4", bad["status"])

    def test_it_downgrades_and_upgrades_again(self, engine):
        from sqlalchemy import text

        e, alembic = engine
        alembic("downgrade", PREVIOUS)
        with e.connect() as c:
            assert c.execute(text("SELECT to_regclass('admin_device_authorizations')")).scalar() is None
            for table in SESSION_TABLES:
                cols = set(c.execute(text("SELECT column_name FROM information_schema.columns "
                                          "WHERE table_name = :t"), {"t": table}).scalars())
                assert not {"kind", "scope", "client", "host_label"} & cols
        alembic("upgrade", REVISION)
