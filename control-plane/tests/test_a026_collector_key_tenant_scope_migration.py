# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A collector key id is unique per tenant: two tenants may hold the same
key id, one tenant may not hold it twice. The Postgres-gated class applies the
revision to a fresh database, probes both, downgrades to the revision before it and back.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.discovery import CollectorKey

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a026_collector_key_tenant_scope"
PREVIOUS = "a025_discovery_gateway_evidence"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_gateway_evidence(self):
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

    def test_the_model_keys_by_tenant_and_key_id(self):
        assert [c.name for c in CollectorKey.__table__.primary_key.columns] == ["tenant_id", "key_id"]


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("final_dxs1_a026"):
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


def _key(tenant, key_id="shared"):
    from sqlalchemy import text

    # At head a key carries an expiry.
    return text(
        "INSERT INTO collector_keys (tenant_id, key_id, collector_id, public_key, expires_at) "
        f"VALUES ('{tenant}', '{key_id}', 'c', 'pk', now() + interval '1 day')"
    )


class TestOnPostgres:
    def test_two_tenants_may_share_a_key_id_one_tenant_may_not_repeat_it(self, database):
        from sqlalchemy.exc import IntegrityError

        engine, _ = database
        with engine.begin() as c:
            c.execute(_key("t1"))
            c.execute(_key("t2"))
        with pytest.raises(IntegrityError):
            with engine.begin() as c:
                c.execute(_key("t1"))
        with engine.begin() as c:
            c.execute(__import__("sqlalchemy").text("DELETE FROM collector_keys"))

    def test_downgrade_and_upgrade_round_trip(self, database):
        _, alembic = database
        alembic("downgrade", PREVIOUS)
        alembic("upgrade", "head")
