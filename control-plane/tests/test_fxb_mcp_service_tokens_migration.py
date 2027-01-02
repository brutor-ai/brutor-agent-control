# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The service token of an MCP server that authenticates with the OAuth client
credentials grant, in the schema.

* `mcp_servers.service_oauth_client_id` names the OAuth App Client the gateway
  obtains the server's token with. It is required for the auth type
  `oauth_client_credentials` and refused for every other one (a CHECK), and a
  client a server uses cannot be deleted (ON DELETE RESTRICT).
* `oauth_app_clients.token_audience` is the `resource` the gateway sends with
  the grant.
* `mcp_service_tokens` holds the one token the gateway keeps for a server,
  sealed on the keyring for its row; the rows go with their server, tenant
  and client.

The Postgres-gated class applies the revision, its downgrade and the revision
again on a fresh database and probes each rule with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.database.models import MCPServer, MCPServiceToken, OAuthAppClient
from app.services.keyring.columns import by_name
from app.services.keyring.context import Row

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_mcp_service_tokens"
PREVIOUS = "fxb_mcp_facade_clients"
AUTH_TYPE = "oauth_client_credentials"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_facade_clients(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)

    def test_its_downgrade_undoes_every_change(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in (
            "create_table", "mcp_service_tokens", "service_oauth_client_id", "token_audience",
            "ix_mcp_servers_service_oauth_client", "ck_mcp_servers_service_oauth_client",
        ):
            assert name in up, name
        for name in (
            "drop_table", "drop_constraint", "drop_index", "drop_column",
            "service_oauth_client_id", "token_audience", "ck_mcp_servers_service_oauth_client",
        ):
            assert name in down, name


class TestModel:
    def test_a_server_names_its_service_client_and_the_client_cannot_go_while_it_does(self):
        column = MCPServer.__table__.c.service_oauth_client_id
        assert column.nullable is True
        assert {(fk.target_fullname, fk.ondelete) for fk in column.foreign_keys} == {
            ("oauth_app_clients.id", "RESTRICT")
        }
        indexes = {i.name: [c.name for c in i.columns] for i in MCPServer.__table__.indexes}
        assert indexes["ix_mcp_servers_service_oauth_client"] == ["service_oauth_client_id"]

    def test_the_client_is_required_for_the_auth_type_and_refused_for_any_other(self):
        checks = {c.name: str(c.sqltext) for c in MCPServer.__table__.constraints if hasattr(c, "sqltext")}
        rule = checks["ck_mcp_servers_service_oauth_client"]
        assert f"COALESCE(auth_type, 'none') = '{AUTH_TYPE}'" in rule
        assert "service_oauth_client_id IS NOT NULL" in rule

    def test_a_client_has_an_optional_token_audience(self):
        column = OAuthAppClient.__table__.c.token_audience
        assert column.nullable is True and column.comment

    def test_a_token_row_belongs_to_one_server_and_goes_with_its_server_tenant_and_client(self):
        table = MCPServiceToken.__table__
        assert [c.name for c in table.primary_key.columns] == ["mcp_server_id"]
        targets = {fk.target_fullname: fk.ondelete for c in table.c for fk in c.foreign_keys}
        assert targets == {
            "mcp_servers.id": "CASCADE", "tenants.id": "CASCADE", "oauth_app_clients.id": "CASCADE",
        }
        for name in (
            "tenant_id", "oauth_client_id", "client_fingerprint", "encrypted_access_token",
            "token_type", "expires_at", "obtained_at",
        ):
            assert table.c[name].nullable is False, name
        assert table.c.scope.nullable is True
        assert table.c.client_fingerprint.type.length == 64
        assert table.c.expires_at.type.timezone and table.c.obtained_at.type.timezone
        assert table.comment and all(c.comment for c in table.c)

    def test_the_token_is_a_sealed_column_bound_to_its_server_row(self):
        sealed = by_name()["mcp_service_tokens.encrypted_access_token"]
        assert sealed.key == "mcp_server_id" and sealed.tenant == "tenant_id"
        assert sealed.writer == "core"
        # The core seals it for this row: table, column, the server's id and
        # the tenant; the re-encryption job opens it with the same context.
        assert sealed.context_of("mcp-1", {"tenant_id": "t1"}) == Row(
            "mcp_service_tokens", "encrypted_access_token", "mcp-1", "t1"
        ).context()

    def test_no_other_token_column(self):
        names = {c.name for c in MCPServiceToken.__table__.c}
        assert {n for n in names if "token" in n and n != "token_type"} == {"encrypted_access_token"}
        assert not {n for n in names if "refresh" in n or "secret" in n}


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from app.database.models import IdPServer
    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("fxb_mcp3_ctl_service_tokens"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", REVISION)
        alembic("downgrade", PREVIOUS)
        engine = create_engine(url, future=True)
        with engine.connect() as c:
            gone = c.execute(text(
                "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND "
                "((table_name = 'mcp_servers' AND column_name = 'service_oauth_client_id') OR "
                "(table_name = 'oauth_app_clients' AND column_name = 'token_audience') OR "
                "table_name = 'mcp_service_tokens')"
            )).scalar()
        assert gone == 0, "the downgrade left a column or the table"
        alembic("upgrade", REVISION)
        with engine.begin() as c:
            for tenant in ("t1", "t2"):
                c.execute(text(
                    "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                    "is_default, is_trial, suspended, features, settings) VALUES "
                    f"('{tenant}','{tenant}','T','a@{tenant}.example',true,false,false,false,'{{}}','{{}}')"
                ))
                # Through the tables at the revision: the models' Python-side
                # defaults fill the rest.
                c.execute(_insert_at_revision(c, IdPServer,
                    id=f"idp-{tenant}", tenant_id=tenant, name="IdP", type="generic",
                    issuer=f"https://idp.{tenant}.example", supports_client_credentials=True,
                ))
        yield engine
        engine.dispose()


def _insert_at_revision(c, model, **values):
    """An INSERT of `values` into `model`'s table as the database holds it at
    REVISION, not as the model holds it at head: the revisions after this one
    add columns of their own (`idp_servers.trust_bundle_grace_s`, ...). The
    model's Python-side defaults fill the columns the table has at REVISION and
    `values` leaves out; a value for a column it does not have is an error."""
    from sqlalchemy import MetaData, Table

    table = Table(model.__tablename__, MetaData(), autoload_with=c)
    missing = set(values) - set(table.c.keys())
    assert not missing, f"{model.__tablename__} has no {sorted(missing)} at {REVISION}"
    row = dict(values)
    for column in model.__table__.c:
        default = column.default
        if column.name in row or column.name not in table.c or default is None:
            continue
        if default.is_scalar:
            row[column.name] = default.arg
        elif default.is_callable:
            row[column.name] = default.arg(None)
    return table.insert().values(**row)


def _client(c, ident: str, tenant: str = "t1") -> None:
    from app.database.models import OAuthAppClient

    c.execute(_insert_at_revision(c, OAuthAppClient,
        id=ident, tenant_id=tenant, name=ident, app_type="service", idp_id=f"idp-{tenant}",
        client_id=f"client-{ident}", encrypted_client_secret="sealed", redirect_uri="https://a.example/cb",
        scopes=["read"], client_type="confidential", supports_pkce=False,
        allowed_grant_types=["client_credentials"], token_audience="https://api.example",
    ))


def _server(c, ident: str, auth_type, client=None, tenant: str = "t1") -> None:
    from app.database.models import MCPServer

    c.execute(_insert_at_revision(c, MCPServer,
        id=ident, tenant_id=tenant, name=ident, base_url=f"https://{ident}.example", auth_type=auth_type,
        service_oauth_client_id=client,
    ))


def _token(c, server: str, client: str, tenant: str = "t1") -> None:
    from sqlalchemy import text

    c.execute(text(
        "INSERT INTO mcp_service_tokens (mcp_server_id, tenant_id, oauth_client_id, client_fingerprint, "
        "encrypted_access_token, expires_at) VALUES (:s, :t, :c, repeat('a', 64), 'sealed', now() + interval '1 hour')"
    ), {"s": server, "t": tenant, "c": client})


def _refused(engine, write) -> bool:
    from sqlalchemy.exc import IntegrityError

    with engine.connect() as c:
        try:
            with c.begin():
                write(c)
            return False
        except IntegrityError:
            return True


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_the_auth_type_requires_a_service_client(self, engine):
        assert not _refused(engine, lambda c: _client(c, "oac-1"))
        assert _refused(engine, lambda c: _server(c, "mcp-no-client", AUTH_TYPE))
        assert not _refused(engine, lambda c: _server(c, "mcp-cc", AUTH_TYPE, "oac-1"))

    def test_any_other_auth_type_refuses_a_service_client(self, engine):
        assert not _refused(engine, lambda c: _client(c, "oac-other"))
        for auth_type in ("none", "bearer", "oauth", None):
            assert _refused(engine, lambda c, a=auth_type: _server(c, f"mcp-{a}", a, "oac-other")), auth_type
            assert not _refused(engine, lambda c, a=auth_type: _server(c, f"mcp-{a}", a)), auth_type

    def test_switching_away_must_clear_the_client(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (_client(c, "oac-switch"), _server(c, "mcp-switch", AUTH_TYPE, "oac-switch")))
        assert _refused(engine, lambda c: c.execute(text(
            "UPDATE mcp_servers SET auth_type = 'bearer' WHERE id = 'mcp-switch'")))
        assert not _refused(engine, lambda c: c.execute(text(
            "UPDATE mcp_servers SET auth_type = 'bearer', service_oauth_client_id = NULL WHERE id = 'mcp-switch'")))

    def test_an_unknown_client_is_refused(self, engine):
        assert _refused(engine, lambda c: _server(c, "mcp-ghost", AUTH_TYPE, "oac-nobody"))

    def test_a_client_a_server_uses_cannot_be_deleted(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (_client(c, "oac-used"), _server(c, "mcp-used", AUTH_TYPE, "oac-used")))
        assert _refused(engine, lambda c: c.execute(text("DELETE FROM oauth_app_clients WHERE id = 'oac-used'")))
        assert not _refused(engine, lambda c: c.execute(text(
            "UPDATE mcp_servers SET auth_type = 'none', service_oauth_client_id = NULL WHERE id = 'mcp-used'")))
        assert not _refused(engine, lambda c: c.execute(text("DELETE FROM oauth_app_clients WHERE id = 'oac-used'")))

    def test_a_token_row_has_its_defaults_and_names_a_real_server_and_client(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (
            _client(c, "oac-tok"), _server(c, "mcp-tok", AUTH_TYPE, "oac-tok"), _token(c, "mcp-tok", "oac-tok")))
        with engine.connect() as c:
            row = c.execute(text(
                "SELECT token_type, obtained_at IS NOT NULL, scope FROM mcp_service_tokens WHERE mcp_server_id = 'mcp-tok'"
            )).one()
        assert tuple(row) == ("Bearer", True, None)
        # One row per server.
        assert _refused(engine, lambda c: _token(c, "mcp-tok", "oac-tok"))
        assert _refused(engine, lambda c: _token(c, "mcp-nobody", "oac-tok"))
        assert _refused(engine, lambda c: (_server(c, "mcp-tok2", AUTH_TYPE, "oac-tok"), _token(c, "mcp-tok2", "oac-nobody")))

    def test_the_token_goes_with_its_server(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (
            _client(c, "oac-srv"), _server(c, "mcp-srv", AUTH_TYPE, "oac-srv"), _token(c, "mcp-srv", "oac-srv")))
        with engine.begin() as c:
            c.execute(text("DELETE FROM mcp_servers WHERE id = 'mcp-srv'"))
            left = c.execute(text("SELECT count(*) FROM mcp_service_tokens WHERE mcp_server_id = 'mcp-srv'")).scalar()
        assert left == 0

    def test_a_token_obtained_with_a_former_client_goes_with_that_client(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (
            _client(c, "oac-old"), _client(c, "oac-new"), _server(c, "mcp-moved", AUTH_TYPE, "oac-old"),
            _token(c, "mcp-moved", "oac-old"),
            c.execute(text("UPDATE mcp_servers SET service_oauth_client_id = 'oac-new' WHERE id = 'mcp-moved'")),
        ))
        with engine.begin() as c:
            c.execute(text("DELETE FROM oauth_app_clients WHERE id = 'oac-old'"))
            left = c.execute(text("SELECT count(*) FROM mcp_service_tokens WHERE mcp_server_id = 'mcp-moved'")).scalar()
        assert left == 0

    def test_a_tenant_goes_with_its_servers_clients_and_tokens(self, engine):
        """Deleting a tenant deletes its servers and its clients in the same
        statement: the RESTRICT between them must not stop it."""
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (
            _client(c, "oac-t2", "t2"), _server(c, "mcp-t2", AUTH_TYPE, "oac-t2", "t2"),
            _token(c, "mcp-t2", "oac-t2", "t2")))
        with engine.begin() as c:
            c.execute(text("DELETE FROM tenants WHERE id = 't2'"))
            left = [
                c.execute(text(f"SELECT count(*) FROM {table} WHERE tenant_id = 't2'")).scalar()
                for table in ("mcp_service_tokens", "mcp_servers", "oauth_app_clients")
            ]
        assert left == [0, 0, 0]

    def test_an_identity_provider_a_service_client_belongs_to_cannot_go_while_a_server_uses_it(self, engine):
        from sqlalchemy import text

        assert not _refused(engine, lambda c: (_client(c, "oac-idp"), _server(c, "mcp-idp", AUTH_TYPE, "oac-idp")))
        assert _refused(engine, lambda c: c.execute(text("DELETE FROM idp_servers WHERE id = 'idp-t1'")))
