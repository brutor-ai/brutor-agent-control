# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Administrators' authentication, the revision after the tombstones (no lock,
recovery codes, second-factor resets, service accounts, case-blind names) and
dynamic client registration that is off until opened.

Held on the revision's text, on the models it must agree with, and on
Postgres (BRUTOR_PG_TESTS=1): the case-blind unique indexes refuse a name in
another case, the new checks hold, a provider's registration is off by
default, and the revision downgrades and upgrades again.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models.admin import SystemAdmin, TenantAdmin

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a007_admin_auth_hardening"
NEW_TABLES = (
    "admin_recovery_codes", "admin_mfa_resets", "service_accounts", "service_account_tokens",
    "dcr_initial_access_tokens",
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
    def test_it_follows_the_portal_self_registration(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "a006_portal_self_registration")

    def test_the_chain_stays_linear_after_it(self):
        followers = [p for p in VERSIONS.glob("*.py") if f'down_revision: Union[str, None] = "{REVISION}"' in p.read_text()]
        assert len(followers) <= 1, followers

    def test_up_and_down_name_the_same_things(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in (*NEW_TABLES, "locked_until", "backup_codes", "dcr_mode", "ck_idp_servers_dcr_mode",
                     "registration_access_token_sha256", "registration_metadata",
                     "uix_tenant_admins_tenant_username", "uix_system_admins_email", "is_locked",
                     "ix_tenant_admins_tenant_locked", "ck_oauth_app_clients_redirect_uri"):
            assert name in up and name in down, name

    def test_the_models_dropped_what_the_revision_drops(self):
        for model in (TenantAdmin, SystemAdmin):
            columns = set(model.__table__.columns.keys())
            assert not {"locked_until", "backup_codes", "is_locked"} & columns


pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)


@pytest.fixture(scope="module")
def migrated():
    import subprocess
    import sys
    import textwrap

    from tests.admin_endpoint_harness import throwaway_pg_database

    gen = throwaway_pg_database("a007")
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

    def test_names_and_addresses_are_unique_in_any_case(self, migrated):
        from sqlalchemy import exc, text

        from tests.test_a002_identity_presets_migration import _insert

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
                    _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})
                _insert(conn, "tenant_roles", {"id": "'r1'", "name": "'r'"})
                _insert(conn, "tenant_admins", {"id": "'a1'", "role_id": "'r1'", "username": "'Alice'",
                                                "email": "'Alice@Example.com'"})
                # Another tenant may have its own alice.
            for column, value in (("username", "'ALICE'"), ("email", "'alice@example.COM'")):
                values = {"id": "'a2'", "role_id": "'r1'", "username": "'bob'", "email": "'bob@example.com'"}
                values[column] = value
                with pytest.raises(exc.IntegrityError, match=f"uix_tenant_admins_tenant_{column}"):
                    with engine.begin() as conn:
                        _insert(conn, "tenant_admins", values)
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM tenant_admins WHERE id = 'a1'"))
                conn.execute(text("DELETE FROM tenant_roles WHERE id = 'r1'"))
        finally:
            engine.dispose()

    def test_a_provider_registers_nobody_until_opened(self, migrated):
        from sqlalchemy import exc, text

        from tests.test_a002_identity_presets_migration import _insert

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
                    _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})
                _insert(conn, "idp_servers", {"id": "'i1'", "protocol": "'oidc'"})
                assert conn.execute(text("SELECT dcr_mode FROM idp_servers WHERE id = 'i1'")).scalar() == "disabled"
            with pytest.raises(exc.IntegrityError, match="ck_idp_servers_dcr_mode"):
                with engine.begin() as conn:
                    conn.execute(text("UPDATE idp_servers SET dcr_mode = 'anyone' WHERE id = 'i1'"))
            with pytest.raises(exc.IntegrityError, match="ck_admin_recovery_codes_sha256"):
                with engine.begin() as conn:
                    conn.execute(text(
                        "INSERT INTO admin_recovery_codes (id, principal, admin_id, code_sha256) "
                        "VALUES ('c1', 'tenant', 'a1', 'plaintext')"
                    ))
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM idp_servers WHERE id = 'i1'"))
        finally:
            engine.dispose()

    def test_the_database_holds_the_redirect_uri_rule(self, migrated):
        from sqlalchemy import exc, text

        from tests.test_a002_identity_presets_migration import _insert

        url, _ = migrated
        engine = self._engine(url)
        try:
            with engine.begin() as conn:
                if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
                    _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})
                _insert(conn, "idp_servers", {"id": "'i2'", "protocol": "'oidc'"})
                _insert(conn, "oauth_app_clients", {"id": "'c1'", "idp_id": "'i2'",
                                                    "redirect_uri": "'com.example.app:/cb'"})
            with pytest.raises(exc.IntegrityError, match="ck_oauth_app_clients_redirect_uri"):
                with engine.begin() as conn:
                    _insert(conn, "oauth_app_clients", {"id": "'c2'", "idp_id": "'i2'",
                                                        "redirect_uri": "'javascript:alert(1)'"})
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM oauth_app_clients WHERE id = 'c1'"))
                conn.execute(text("DELETE FROM idp_servers WHERE id = 'i2'"))
        finally:
            engine.dispose()

    def test_the_revision_downgrades_and_upgrades_again(self, migrated):
        from sqlalchemy import inspect

        url, alembic = migrated
        alembic("a006_portal_self_registration", "downgrade")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert not set(NEW_TABLES) & set(insp.get_table_names())
            assert "locked_until" in {c["name"] for c in insp.get_columns("tenant_admins")}
            assert "uix_tenant_admins_tenant_username" in {c["name"] for c in insp.get_unique_constraints("tenant_admins")}
        finally:
            engine.dispose()
        alembic("head")
        engine = self._engine(url)
        try:
            insp = inspect(engine)
            assert set(NEW_TABLES) <= set(insp.get_table_names())
            assert "locked_until" not in {c["name"] for c in insp.get_columns("tenant_admins")}
        finally:
            engine.dispose()
