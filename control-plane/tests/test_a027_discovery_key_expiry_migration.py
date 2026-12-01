# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Collector keys expire and rotate: `expires_at` is required and
`superseded_by` names a rotated key's successor. The Postgres-gated class
applies the revision to a fresh database, probes the columns, downgrades to
the revision before it and back.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.discovery import CollectorKey

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a027_discovery_key_expiry"
PREVIOUS = "a026_collector_key_tenant_scope"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_tenant_scope(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        script = ScriptDirectory.from_config(config)
        (head,) = script.get_heads()
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_the_model_carries_the_columns(self):
        cols = CollectorKey.__table__.c
        assert not cols.expires_at.nullable
        assert cols.superseded_by.nullable


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("final_dxs1_a027"):
        if url is None:
            pytest.skip("needs BRUTOR_PG_TESTS=1 (Postgres)")
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            for t in ("t1", "t2"):
                c.execute(text(
                    "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                    "is_default, is_trial, suspended, features, settings) VALUES "
                    f"('{t}','{t}','{t}','ops@{t}.test', true, false, false, false, '{{}}', '{{}}')"))
        yield engine, alembic
        engine.dispose()


class TestOnPostgres:
    def test_a_key_needs_an_expiry(self, database):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        engine, _ = database
        with pytest.raises(IntegrityError):
            with engine.begin() as c:
                c.execute(text("INSERT INTO collector_keys (tenant_id, key_id, collector_id, public_key) "
                               "VALUES ('t1', 'k', 'c', 'pk')"))
        with engine.begin() as c:
            c.execute(text("INSERT INTO collector_keys (tenant_id, key_id, collector_id, public_key, "
                           "expires_at, superseded_by) VALUES ('t1', 'k', 'c', 'pk', now() + interval '1 day', 'k2')"))
            c.execute(text("DELETE FROM collector_keys"))

    def test_downgrade_and_upgrade_round_trip(self, database):
        _, alembic = database
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", "head")
