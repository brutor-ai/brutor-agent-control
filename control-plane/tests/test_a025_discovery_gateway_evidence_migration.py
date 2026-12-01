# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A discovered asset is governed only on gateway evidence.

`discovered_assets.governance_status` widens to String(32) for
`registered_not_observed` (a config match with no gateway traffic in the
observation window), and `gateway_observed_at` records the gateway request
behind a `governed` verdict. The Postgres-gated class applies the revision to
a fresh database, downgrades to the revision before it, applies it again, and probes both.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.discovery import GOVERNANCE_STATUSES, DiscoveredAsset

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a025_discovery_gateway_evidence"
PREVIOUS = "a024_discovery_event_hash"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_event_hash(self):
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

    def test_the_column_holds_every_status(self):
        width = DiscoveredAsset.__table__.c.governance_status.type.length
        assert width == 32
        assert max(len(s) for s in GOVERNANCE_STATUSES) <= width
        assert "registered_not_observed" in GOVERNANCE_STATUSES
        assert "gateway_observed_at" in DiscoveredAsset.__table__.c


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("final_dxs1_a025"):
        if url is None:
            pytest.skip("needs BRUTOR_PG_TESTS=1 (Postgres)")
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        yield url, alembic


def _columns(url):
    from sqlalchemy import create_engine, text

    engine = create_engine(url, future=True)
    try:
        with engine.connect() as c:
            return {
                name: length
                for name, length in c.execute(text(
                    "SELECT column_name, character_maximum_length FROM information_schema.columns "
                    "WHERE table_name = 'discovered_assets'"
                ))
            }
    finally:
        engine.dispose()


class TestOnPostgres:
    def test_head_has_the_wide_status_and_the_evidence_column(self, database):
        url, _ = database
        cols = _columns(url)
        assert cols["governance_status"] == 32
        assert "gateway_observed_at" in cols

    def test_downgrade_and_upgrade_round_trip(self, database):
        url, alembic = database
        alembic("downgrade", PREVIOUS)
        cols = _columns(url)
        assert cols["governance_status"] == 16
        assert "gateway_observed_at" not in cols
        alembic("upgrade", "head")
        cols = _columns(url)
        assert cols["governance_status"] == 32
        assert "gateway_observed_at" in cols
