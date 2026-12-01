# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Network sightings and the identity detector's cursor: the revision after the
agent identity tombstones, and the models.

The Postgres-gated class applies the revision on a fresh database, probes the
checks and the primary keys, and downgrades and upgrades it again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest
from sqlalchemy import BigInteger, CheckConstraint, DateTime, String

from app.database.models.credential_sighting import (
    NETWORK_CLASSES,
    CredentialClientSighting,
    CredentialNetworkSighting,
    GAP_REASONS,
    IdentityDetectionCursor,
    SightingGap,
)

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a008_network_findings"
TABLES = ("credential_network_sightings", "credential_client_sightings", "identity_detection_cursors", "sighting_gaps")
INDEXES = ("ix_cns_last_seen", "ix_cns_noticed", "ix_ccs_last_seen", "ix_ccs_noticed", "ix_sighting_gaps_tenant")


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check(model, name: str) -> str:
    (check,) = [c for c in model.__table__.constraints if isinstance(c, CheckConstraint) and c.name == name]
    return str(check.sqltext)


class TestRevision:
    def test_it_follows_the_admin_auth_hardening(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "a007_admin_auth_hardening")

    def test_the_chain_stays_linear_after_it(self):
        followers = [p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()]
        assert len(followers) <= 1, followers

    def test_it_creates_and_drops_the_tables_and_the_indexes(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in TABLES + INDEXES:
            assert name in up and name in down, name
        for name in ("ck_cns_class", "ck_cns_counts", "ck_ccs_counts", "ck_sighting_gaps_reason",
                     "ck_sighting_gaps_tenant", "ck_sighting_gaps_window"):
            assert name in up, name


class TestModel:
    def test_the_network_sighting_columns(self):
        c = CredentialNetworkSighting.__table__.columns
        assert [col.name for col in CredentialNetworkSighting.__table__.primary_key.columns] == [
            "tenant_id", "credential_ref", "source_network"]
        assert isinstance(c["credential_ref"].type, String) and c["credential_ref"].type.length == 512
        assert c["source_network"].type.length == 64 and not c["source_network"].nullable
        assert c["network_class"].type.length == 16 and not c["network_class"].nullable
        assert c["network_label"].nullable
        assert isinstance(c["calls"].type, BigInteger)
        for name in ("first_seen", "last_seen", "noticed_at", "returned_at", "expected_at"):
            assert isinstance(c[name].type, DateTime) and c[name].type.timezone, name
        assert c["noticed_at"].server_default is not None

    def test_the_client_sighting_columns(self):
        c = CredentialClientSighting.__table__.columns
        assert [col.name for col in CredentialClientSighting.__table__.primary_key.columns] == [
            "tenant_id", "credential_ref", "client_label"]
        assert c["client_label"].type.length == 64
        assert "returned_at" not in c and "source_network" not in c

    def test_the_cursor(self):
        c = IdentityDetectionCursor.__table__.columns
        assert [col.name for col in IdentityDetectionCursor.__table__.primary_key.columns] == ["tenant_id"]
        assert not c["sightings_cursor"].nullable

    def test_the_gaps(self):
        c = SightingGap.__table__.columns
        assert c["tenant_id"].nullable and not c["window_from"].nullable and not c["window_to"].nullable
        assert c["rescanned_at"].nullable
        reasons = ",".join(f"'{r}'" for r in GAP_REASONS)
        assert _check(SightingGap, "ck_sighting_gaps_reason") == f"reason IN ({reasons})"
        assert _check(SightingGap, "ck_sighting_gaps_tenant") == "(tenant_id IS NULL) = (reason = 'writer')"

    def test_the_checks(self):
        classes = ",".join(f"'{k}'" for k in NETWORK_CLASSES)
        assert _check(CredentialNetworkSighting, "ck_cns_class") == f"network_class IN ({classes})"
        assert _check(CredentialNetworkSighting, "ck_cns_counts") == "calls >= 1 AND last_seen >= first_seen"
        assert _check(CredentialClientSighting, "ck_ccs_counts") == "calls >= 1 AND last_seen >= first_seen"


pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)


@pytest.fixture(scope="module")
def migrated():
    """A fresh database at head, reached through the revisions."""
    import subprocess
    import sys
    import textwrap

    from tests.admin_endpoint_harness import throwaway_pg_database

    gen = throwaway_pg_database("a008")
    url = next(gen)
    env = {**os.environ, "DATABASE_URL": url, "ENCRYPTION_KEY": os.environ.get("ENCRYPTION_KEY", "a" * 44 + "=")}

    def alembic(target: str, verb: str = "upgrade") -> None:
        code = f"""
            from app.database import _alembic_config
            from alembic import command
            command.{verb}(_alembic_config(), {target!r})
            print("ALEMBIC_OK")
        """
        proc = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=Path(__file__).resolve().parents[1],
                              env=env, capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0 and "ALEMBIC_OK" in proc.stdout, proc.stderr[-3000:]

    try:
        alembic("head")
        yield url, alembic
    finally:
        gen.close()


@pg
class TestOnPostgres:
    def _engine(self, url):
        from sqlalchemy import create_engine

        return create_engine(url)

    def _seed(self, conn):
        from sqlalchemy import text

        from tests.test_a002_identity_presets_migration import _insert

        if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
            _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})

    def _sighting(self, conn, **over):
        from sqlalchemy import text

        values = {"tenant_id": "t1", "credential_ref": "api_key:k1", "source_network": "203.0.113.0/24",
                  "network_class": "other", "calls": 1}
        values.update(over)
        conn.execute(text(
            "INSERT INTO credential_network_sightings "
            "(tenant_id, credential_ref, source_network, network_class, first_seen, last_seen, calls) "
            "VALUES (:tenant_id, :credential_ref, :source_network, :network_class, now(), now(), :calls)"
        ), values)

    def test_a_pair_is_one_row_and_noticed_at_is_database_time(self, migrated):
        from sqlalchemy import exc, text

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._seed(conn)
                self._sighting(conn)
                noticed = conn.execute(text("SELECT noticed_at IS NOT NULL FROM credential_network_sightings")).scalar()
                assert noticed is True
            with pytest.raises(exc.IntegrityError, match="pk_credential_network_sightings"):
                with engine.begin() as conn:
                    self._sighting(conn)
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM credential_network_sightings"))
        finally:
            engine.dispose()

    @pytest.mark.parametrize("over, check", [
        ({"network_class": "dmz"}, "ck_cns_class"),
        ({"calls": 0}, "ck_cns_counts"),
    ])
    def test_the_checks_hold(self, migrated, over, check):
        from sqlalchemy import exc

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._seed(conn)
            with pytest.raises(exc.IntegrityError, match=check):
                with engine.begin() as conn:
                    self._sighting(conn, **over)
        finally:
            engine.dispose()

    def test_the_revision_downgrades_and_upgrades_again(self, migrated):
        from sqlalchemy import inspect

        url, alembic = migrated
        alembic("a007_admin_auth_hardening", "downgrade")
        engine = self._engine(url)
        try:
            assert not set(TABLES) & set(inspect(engine).get_table_names())
        finally:
            engine.dispose()
        alembic("head")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert set(TABLES) <= set(insp.get_table_names())
            assert {"ix_cns_last_seen", "ix_cns_noticed"} <= {i["name"] for i in insp.get_indexes("credential_network_sightings")}
        finally:
            engine.dispose()
