# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The generation of a stored OAuth credential, and the credential kind of the
OAuth facade's MCP access token, in the schema.

* `oauth_tokens.credential_generation` is set for every row and replaced by
  the database whenever the row is revoked, by whichever writer revokes it,
  so every MCP access or refresh token issued before a revocation names a
  generation the row never has again (not after the person authorizes again
  either).
* `proxy_logs.credential_kind` takes `mcp_oauth_token`, and still refuses a
  kind nobody defined.
* `end_user_idp_links` holds the federation links: one person per subject,
  one subject per person and identity provider, never across tenants, gone
  with the person or the provider. `end_users` has no link columns.

The Postgres-gated class applies the revision, its downgrade and the revision
again on a fresh database and probes each rule.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import pytest

from app.constants.identity import CREDENTIAL_KINDS
from app.database.models import OAuthToken

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "fxb_mcp_jwt_credential_gen"


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_service_tokens_revision(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, "a013_identity_pop")

    def test_its_downgrade_undoes_it(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        for name in ("credential_generation", "CREATE TRIGGER", "CREATE FUNCTION", "mcp_oauth_token"):
            assert name in up, name
        for name in ("DROP TRIGGER", "DROP FUNCTION", "drop_column"):
            assert name in down, name
        assert 'create_table(\n        "end_user_idp_links"' in up
        assert 'drop_column("end_users", "idp_subject")' in up
        assert 'drop_table("end_user_idp_links")' in down
        assert 'add_column(\n        "end_users"' in down

    def test_the_kinds_it_allows_are_the_kinds_the_control_plane_names(self):
        allowed = _revision()._KINDS.replace("'", "").replace(" ", "").split(",")
        assert sorted(allowed) == sorted(CREDENTIAL_KINDS)


class TestModel:
    def test_every_row_has_a_generation(self):
        column = OAuthToken.__table__.c["credential_generation"]
        assert column.nullable is False
        assert "gen_random_uuid" in str(column.server_default.arg)

    def test_the_kind_is_named(self):
        assert "mcp_oauth_token" in CREDENTIAL_KINDS
        assert len("mcp_oauth_token") <= 16, "proxy_logs.credential_kind is VARCHAR(16)"


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("credential_generation"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "heads")
        alembic("downgrade", "a013_identity_pop")
        alembic("upgrade", "heads")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES "
                "('t1','t1','T','a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO oauth_tokens (tenant_id, idp_user_id, mcp_server_id, idp_id, "
                "encrypted_access_token, token_type, expires_at, revoked, refresh_count) VALUES "
                "('t1','alice','srv-1','idp-1','sealed','Bearer', now(), false, 0)"
            ))
        yield engine
        engine.dispose()


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def _generation(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            return c.execute(text(
                "SELECT credential_generation FROM oauth_tokens WHERE idp_user_id = 'alice'"
            )).scalar_one()

    def _set(self, engine, sql):
        from sqlalchemy import text

        with engine.begin() as c:
            c.execute(text(sql))

    def test_a_revocation_replaces_the_generation_and_a_new_authorization_keeps_the_new_one(
        self, engine
    ):
        first = self._generation(engine)
        assert first is not None
        # An update that revokes nothing keeps it.
        self._set(engine, "UPDATE oauth_tokens SET refresh_count = refresh_count + 1")
        assert self._generation(engine) == first
        self._set(engine, "UPDATE oauth_tokens SET revoked = true, revoked_at = now()")
        revoked = self._generation(engine)
        assert revoked != first
        # Revoking a revoked row again changes nothing more.
        self._set(engine, "UPDATE oauth_tokens SET revoked = true")
        assert self._generation(engine) == revoked
        # The person authorizes again: the row stands, with the new generation.
        self._set(engine, "UPDATE oauth_tokens SET revoked = false, revoked_at = NULL")
        assert self._generation(engine) == revoked

    def test_the_credential_kind_takes_the_mcp_oauth_token_only_besides_the_others(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            check = c.execute(text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'ck_proxy_logs_credential_kind'"
            )).scalar_one()
        assert "mcp_oauth_token" in check
        for kind in CREDENTIAL_KINDS:
            assert f"'{kind}'" in check, kind
        assert "'nobody_kind'" not in check


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestFederationLinksOnPostgres:
    @pytest.fixture(scope="class")
    def people(self, engine):
        from sqlalchemy import text
        from sqlalchemy.orm import Session

        from app.database.models.end_user import EndUser
        from app.database.models.idp_server import IdPServer

        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES "
                "('t2','t2','T2','a@t2.example',true,false,false,false,'{}','{}')"
            ))
        with Session(engine) as s:
            for tid in ("t1", "t2"):
                s.add(IdPServer(id=f"idp-{tid}", tenant_id=tid, name=f"idp-{tid}",
                                issuer=f"https://idp-{tid}.test", protocol="oidc", type="manual"))
            s.flush()
            users = {}
            for name, tid in (("ann", "t1"), ("bob", "t1"), ("cat", "t2")):
                u = EndUser(tenant_id=tid, username=name, password_hash="x", is_active=True,
                            is_verified=True, totp_enabled=False)
                s.add(u)
                s.flush()
                users[name] = u.id
            s.commit()
        return users

    def _link(self, engine, tenant, person, idp, subject, linked_by="person", admin=None):
        from sqlalchemy import text

        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO end_user_idp_links (id, tenant_id, end_user_id, idp_server_id, idp_subject, "
                "linked_by, linked_by_admin) VALUES (gen_random_uuid()::text, :t, :p, :i, :s, :b, :a)"
            ), {"t": tenant, "p": person, "i": idp, "s": subject, "b": linked_by, "a": admin})

    def _refused(self, engine, constraint, *args, **kw):
        from sqlalchemy.exc import IntegrityError

        with pytest.raises(IntegrityError) as e:
            self._link(engine, *args, **kw)
        assert e.value.orig.diag.constraint_name == constraint

    def test_end_users_has_no_link_columns(self, engine):
        from sqlalchemy import inspect

        columns = {c["name"] for c in inspect(engine).get_columns("end_users")}
        assert not columns & {"idp_server_id", "idp_subject", "idp_linked_at"}

    def test_the_keys_hold_one_person_per_subject_and_one_subject_per_provider(self, engine, people):
        self._link(engine, "t1", people["ann"], "idp-t1", "sub-1")
        self._refused(engine, "uq_end_user_idp_links_tenant_idp_subject", "t1", people["bob"], "idp-t1", "sub-1")
        self._refused(engine, "uq_end_user_idp_links_person_idp", "t1", people["ann"], "idp-t1", "sub-2")
        # The same subject in another tenant is another person.
        self._link(engine, "t2", people["cat"], "idp-t2", "sub-1")

    def test_a_link_never_crosses_tenants(self, engine, people):
        self._refused(engine, "fk_end_user_idp_links_idp", "t1", people["bob"], "idp-t2", "sub-x")
        self._refused(engine, "fk_end_user_idp_links_person", "t1", people["cat"], "idp-t1", "sub-y")

    def test_who_made_it_is_said_consistently_and_the_subject_is_not_blank(self, engine, people):
        self._refused(engine, "ck_end_user_idp_links_linked_by", "t1", people["bob"], "idp-t1", "s-a",
                      linked_by="robot")
        self._refused(engine, "ck_end_user_idp_links_admin", "t1", people["bob"], "idp-t1", "s-b",
                      linked_by="administrator")
        self._refused(engine, "ck_end_user_idp_links_admin", "t1", people["bob"], "idp-t1", "s-c",
                      admin="admin")
        self._refused(engine, "ck_end_user_idp_links_subject", "t1", people["bob"], "idp-t1", "   ")
        self._link(engine, "t1", people["bob"], "idp-t1", "s-d", linked_by="administrator", admin="admin")

    def test_the_links_go_with_the_person_and_with_the_provider(self, engine, people):
        from sqlalchemy import text

        with engine.begin() as c:
            c.execute(text("DELETE FROM end_users WHERE id = :p"), {"p": people["ann"]})
            assert c.execute(text(
                "SELECT count(*) FROM end_user_idp_links WHERE end_user_id = :p"), {"p": people["ann"]}
            ).scalar_one() == 0
            c.execute(text("DELETE FROM idp_servers WHERE id = 'idp-t2'"))
            assert c.execute(text(
                "SELECT count(*) FROM end_user_idp_links WHERE idp_server_id = 'idp-t2'")
            ).scalar_one() == 0
