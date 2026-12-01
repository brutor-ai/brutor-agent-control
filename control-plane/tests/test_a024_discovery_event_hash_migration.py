# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A discovery event keeps the SHA-256 of the bytes its signature covered.

`discovery_events.content_sha256` (64 lower-case hex characters, required)
is what lets ingest tell a collector's retry (same bytes: `duplicate`) from a
conflicting replay of an `event_id` (different bytes: refused), and it is the
verification record kept in place of the raw body, which is stored redacted.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same column and CHECK; the Postgres-gated class applies the
revision, probes the CHECK, downgrades and upgrades again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a024_discovery_event_hash"
PREVIOUS = "a023_host_fact_sources"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_host_fact_sources(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) <= 32

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.bulk_insert", "INSERT INTO", "UPDATE ", "DELETE FROM"):
            assert verb not in text, verb

    def test_the_model_holds_the_column(self):
        from app.database.models.discovery import DiscoveryEvent

        col = DiscoveryEvent.__table__.c.content_sha256
        assert col.type.length == 64 and col.nullable is False
        names = {c.name for c in DiscoveryEvent.__table__.constraints}
        assert _revision().CHECK in names


_EVENT = (
    "INSERT INTO discovery_events (event_id, tenant_id, received_at, accepted, content_sha256) "
    "VALUES (:e, 't1', now(), true, :h)"
)


@pytest.fixture(scope="module")
def database():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("discovery_event_hash"):
        if url is None:
            pytest.skip("needs BRUTOR_PG_TESTS=1")
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
        yield engine, alembic
        engine.dispose()


def _refused(engine, event_id: str, digest) -> bool:
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(_EVENT), {"e": event_id, "h": digest})
        except IntegrityError:
            tx.rollback()
            return True
        tx.rollback()
        return False


CASES = [
    ("a" * 64, False),
    ("0123456789abcdef" * 4, False),
    ("A" * 64, True),     # upper case: one spelling only
    ("a" * 63, True),
    ("g" * 64, True),
    (None, True),
]


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs BRUTOR_PG_TESTS=1")
class TestOnPostgres:
    def test_the_column_at_head_previous_and_head_again(self, database):
        from sqlalchemy import inspect

        engine, alembic = database
        assert [_refused(engine, f"e{i}", h) for i, (h, _) in enumerate(CASES)] == [r for _, r in CASES]
        alembic("downgrade", PREVIOUS)
        assert "content_sha256" not in {c["name"] for c in inspect(engine).get_columns("discovery_events")}
        alembic("upgrade", "head")
        assert [_refused(engine, f"e{i}", h) for i, (h, _) in enumerate(CASES)] == [r for _, r in CASES]
