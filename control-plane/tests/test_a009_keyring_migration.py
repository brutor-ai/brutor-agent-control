# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation keyring's revision: the key table, the re-encryption
report, a revoked OAuth token's access token that may be NULL, and the
policy templates' closed category. It follows the network findings.

The Postgres-gated class applies the chain on a fresh database, probes the
checks the revision adds (a destroyed root is a retired version's and holds
no wrapped root; one active version; four template categories; a NULL
access token), and downgrades and upgrades it again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a009_keyring"
TABLES = ("keyring_versions", "keyring_reencryption_status")
INDEXES = ("uq_keyring_versions_one_active", "uq_keyring_versions_one_staged", "uq_keyring_versions_one_bootstrap")
CHECKS = (
    "ck_keyring_versions_kid", "ck_keyring_versions_state", "ck_keyring_versions_root",
    "ck_keyring_versions_lengths", "ck_keyring_versions_activate_at", "ck_keyring_versions_retired_at",
    "ck_keyring_versions_deactivated_at", "ck_keyring_reencryption_status_counts",
)


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_network_findings(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "a008_network_findings")

    def test_the_chain_stays_linear_after_it(self):
        followers = [p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()]
        assert len(followers) <= 1, followers

    def test_up_and_down_name_the_same_things(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in TABLES + INDEXES + ("ck_policy_templates_category",):
            assert name in up and name in down, name
        for name in CHECKS:
            assert name in up, name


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

    gen = throwaway_pg_database("a009")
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


def _version(**over) -> dict:
    values = {
        "kid": "k-one", "state": "active", "origin": "wrapped", "backend": "local", "key_ref": "fp",
        "wrapped_root": b"\x01" * 48, "salt": b"\x02" * 32, "check_value": b"\x03" * 16, "created_at": 1,
        "activate_at": None, "deactivated_at": None, "retired_at": None,
    }
    values.update(over)
    return values


@pg
class TestOnPostgres:
    def _engine(self, url):
        from sqlalchemy import create_engine

        return create_engine(url)

    def _insert(self, conn, **over):
        from sqlalchemy import text

        conn.execute(text(
            "INSERT INTO keyring_versions (kid, state, origin, backend, key_ref, wrapped_root, salt, check_value, "
            "created_at, activate_at, deactivated_at, retired_at) VALUES (:kid, :state, :origin, :backend, "
            ":key_ref, :wrapped_root, :salt, :check_value, :created_at, :activate_at, :deactivated_at, :retired_at)"
        ), _version(**over))

    def test_a_destroyed_root_is_a_retired_versions_and_holds_nothing(self, migrated):
        from sqlalchemy import exc, text

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._insert(conn, kid="k-gone", state="retired", origin="destroyed", backend=None,
                             wrapped_root=None, deactivated_at=2, retired_at=3)
            for over in (
                {"kid": "k-live", "origin": "destroyed", "backend": None, "wrapped_root": None},
                {"kid": "k-kept", "state": "retired", "origin": "destroyed", "backend": None,
                 "deactivated_at": 2, "retired_at": 3},
            ):
                with pytest.raises(exc.IntegrityError, match="ck_keyring_versions_root"):
                    with engine.begin() as conn:
                        self._insert(conn, **over)
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM keyring_versions"))
        finally:
            engine.dispose()

    def test_one_version_is_active(self, migrated):
        from sqlalchemy import exc, text

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                self._insert(conn)
            with pytest.raises(exc.IntegrityError, match="uq_keyring_versions_one_active"):
                with engine.begin() as conn:
                    self._insert(conn, kid="k-two")
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM keyring_versions"))
        finally:
            engine.dispose()

    def test_a_template_category_is_one_of_four_and_a_revoked_token_keeps_no_secret(self, migrated):
        from sqlalchemy import inspect

        url, _ = migrated
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            (check,) = [c for c in insp.get_check_constraints("policy_templates")
                        if c["name"] == "ck_policy_templates_category"]
            for category in ("compliance", "security", "cost", "development"):
                assert f"'{category}'" in check["sqltext"], category
            (token,) = [c for c in insp.get_columns("oauth_tokens") if c["name"] == "encrypted_access_token"]
            assert token["nullable"] is True
        finally:
            engine.dispose()

    def test_the_revision_downgrades_and_upgrades_again(self, migrated):
        from sqlalchemy import inspect

        url, alembic = migrated
        alembic("a008_network_findings", "downgrade")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert not set(TABLES) & set(insp.get_table_names())
            assert "ck_policy_templates_category" not in {c["name"] for c in insp.get_check_constraints("policy_templates")}
        finally:
            engine.dispose()
        alembic("head")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert set(TABLES) <= set(insp.get_table_names())
            assert set(INDEXES) <= {i["name"] for i in insp.get_indexes("keyring_versions")}
        finally:
            engine.dispose()
