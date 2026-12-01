# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The clients registered through an MCP server's OAuth facade, in the schema.

* `oauth_facade_clients` holds, per tenant and identity provider, the client
  id the provider issued and the redirect URIs the client registered; the
  provider itself knows only the facade's callback.
* No secret column: a secret the provider issues goes to the client.
* A client id is unique per tenant and provider; the rows go with their
  tenant and provider.

The Postgres-gated class applies the revision, its downgrade and the revision
again on a fresh database and probes each rule with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models import IdPServer, OAuthFacadeClient

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_mcp_facade_clients"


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
        assert (module.revision, module.down_revision) == (REVISION, "fxb_webc_portal_mfa_resets")

    def test_its_downgrade_undoes_the_table(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("create_table", "create_index", "uq_oauth_facade_clients_scope"):
            assert name in up, name
        for name in ("drop_table", "drop_index"):
            assert name in down, name


class TestModel:
    def test_a_client_belongs_to_a_tenant_and_a_provider_and_goes_with_them(self):
        table = OAuthFacadeClient.__table__
        targets = {fk.target_fullname: fk.ondelete for c in table.c for fk in c.foreign_keys}
        assert targets == {"tenants.id": "CASCADE", "idp_servers.id": "CASCADE"}

    def test_it_stores_no_secret(self):
        names = {c.name for c in OAuthFacadeClient.__table__.c}
        assert not {n for n in names if "secret" in n or "token" in n and n != "token_endpoint_auth_method"}

    def test_what_the_facade_needs_is_required(self):
        table = OAuthFacadeClient.__table__
        for name in ("tenant_id", "idp_id", "client_id", "redirect_uris", "token_endpoint_auth_method"):
            assert table.c[name].nullable is False, name


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("facade_clients"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "heads")
        alembic("downgrade", "fxb_webc_portal_mfa_resets")
        alembic("upgrade", "heads")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            for tenant in ("t1", "t2"):
                c.execute(text(
                    "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                    "is_default, is_trial, suspended, features, settings) VALUES "
                    f"('{tenant}','{tenant}','T','a@{tenant}.example',true,false,false,false,'{{}}','{{}}')"
                ))
            # Through the table: its Python-side defaults fill the rest.
            c.execute(IdPServer.__table__.insert().values(
                id="idp-1", tenant_id="t1", name="IdP", type="generic", issuer="https://idp.example",
            ))
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    INSERT = (
        "INSERT INTO oauth_facade_clients (id, tenant_id, idp_id, client_id, redirect_uris, "
        "token_endpoint_auth_method) VALUES (:id, :tenant, :idp, :client, :uris, 'none')"
    )

    def _refused(self, engine, **params) -> bool:
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        values = {"tenant": "t1", "idp": "idp-1", "client": "c-1", "uris": '["https://a/cb"]', **params}
        with engine.connect() as c:
            try:
                with c.begin():
                    c.execute(text(self.INSERT), values)
                return False
            except IntegrityError:
                return True

    def test_a_client_id_is_unique_per_tenant_and_provider(self, engine):
        assert not self._refused(engine, id="fc-1")
        assert self._refused(engine, id="fc-2")
        assert not self._refused(engine, id="fc-3", client="c-2")

    def test_an_unknown_tenant_or_provider_is_refused(self, engine):
        assert self._refused(engine, id="fc-4", tenant="nobody")
        assert self._refused(engine, id="fc-5", idp="nobody")

    def test_redirect_uris_are_required(self, engine):
        assert self._refused(engine, id="fc-6", client="c-9", uris=None)

    def test_the_rows_go_with_their_provider_and_tenant(self, engine):
        from sqlalchemy import text

        assert not self._refused(engine, id="fc-7", client="c-7")
        with engine.begin() as c:
            c.execute(text("DELETE FROM idp_servers WHERE id = 'idp-1'"))
            left = c.execute(text("SELECT count(*) FROM oauth_facade_clients")).scalar()
        assert left == 0
