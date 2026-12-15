# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The SAML, SCIM and SSO-derive schema leftovers are gone.

* The revision follows `cfg6_config_stacks`, and its id fits the version
  table's VARCHAR(32). The one head is `test_alembic_single_head.py`'s to
  hold; the Postgres tests upgrade to this revision, not to whatever head is.
* The models hold none of the dropped objects; `idp_servers.protocol` is NOT
  NULL with the server default `oidc`, and its check names exactly the
  protocols the Community package registers; the knowledge-base mapping
  sources are the two the product writes. `tenant_admins.idp_server_id` and
  `idp_subject` stay (the Core Gateway reads them).
* The guard, on Postgres: the schema at the revision has none of
  the dropped names, no `scim_` table or column anywhere, and no `saml_` column
  on `idp_servers`, `tenants`, `tenant_admins` or `end_users`. It does not
  forbid `saml_*` tables: SAML single sign-on will add its own. The guard finds a dropped
  column planted back.
* On Postgres: a database at the previous head with values in every kind of
  dropped object upgrades, logs its counts (never values), sets a NULL
  protocol to `oidc`, deletes the SCIM and SSO-derive mappings and keeps the
  others; the schema then refuses a NULL or another protocol; the downgrade
  gives back the previous schema (not the data) and the upgrade runs again; a
  row of another protocol refuses the upgrade and changes nothing.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "alembic" / "versions"
REVISION = "r31_saml_scim_leftovers"
PREVIOUS = "cfg6_config_stacks"

#: The dropped columns, by table (the table `scim_tokens` apart).
DROPPED = {
    "idp_servers": {
        "saml_metadata_url", "saml_metadata_xml", "saml_idp_entity_id", "saml_idp_sso_url",
        "saml_idp_certificate", "saml_sp_entity_id", "saml_attribute_mapping", "saml_group_attribute",
        "saml_group_to_role_mapping", "saml_group_to_end_user_group_mapping", "saml_force_authn",
        "saml_want_assertions_signed", "saml_last_metadata_refresh", "trust_saml_email_unverified",
        "target_user_type",
    },
    "tenant_admins": {"idp_last_login"},
    "end_users": {"idp_last_login"},
    "tenants": {"kb_oidc_auto_derive_enabled"},
    "kb_connectors": {"auto_derive_from_oidc"},
}
NO_SAML_COLUMN_ON = ("idp_servers", "tenants", "tenant_admins", "end_users")
#: Leftovers too, and kept: the Core Gateway's approval separation of
#: duties reads them (`services/agent_approval.rs`).
KEPT_READ = {"tenant_admins": {"idp_server_id", "idp_subject"}}


def _revision():
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    spec = importlib.util.spec_from_file_location(REVISION, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_it_follows_the_config_stacks_revision():
    module = _revision()
    assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
    assert len(REVISION) <= 32


def test_the_revision_drops_exactly_what_the_rfc_names():
    module = _revision()
    dropped: dict = {}
    for table, column, _default in module.DROPPED_COLUMNS:
        dropped.setdefault(table, set()).add(column)
    assert dropped == DROPPED


def test_the_models_hold_none_of_it():
    import app.database.models  # noqa: F401  (registers every table)
    from app.database import Base

    tables = Base.metadata.tables
    assert "scim_tokens" not in tables
    assert not [t for t in tables if t.startswith("scim_")]
    for table, columns in DROPPED.items():
        assert not columns & set(tables[table].c.keys()), table
    for table in NO_SAML_COLUMN_ON:
        assert not [c for c in tables[table].c.keys() if c.startswith("saml_")], table
    for table in tables.values():
        assert not [c for c in table.c.keys() if c.startswith("scim_")], table.name
    for table, columns in KEPT_READ.items():
        assert columns <= set(tables[table].c.keys()), table
    with pytest.raises(ImportError):
        importlib.import_module("app.database.models.scim_token")


def test_the_protocol_is_total_and_its_check_is_the_registrys():
    from app.composition.identity import BUILTIN_IDENTITY_PROTOCOLS
    from app.database.models.idp_server import IDP_PROTOCOLS, IdPServer

    column = IdPServer.__table__.c.protocol
    assert column.nullable is False
    assert column.server_default.arg == "oidc"
    assert set(IDP_PROTOCOLS) == {spec.name for spec in BUILTIN_IDENTITY_PROTOCOLS}
    assert set(_revision().PROTOCOLS) == set(IDP_PROTOCOLS)
    (check,) = [c for c in IdPServer.__table__.constraints if c.name == "ck_idp_servers_protocol"]
    assert str(check.sqltext) == "protocol IN ('oidc', 'aws_iam')"


def test_the_mapping_sources_are_the_two_the_product_writes():
    from app.database.models.kb_connector_identity import ALLOWED_MAPPING_SOURCES, KbConnectorIdentityMapping

    assert ALLOWED_MAPPING_SOURCES == ("manual", "self_link")
    assert tuple(_revision().MAPPING_SOURCES) == ALLOWED_MAPPING_SOURCES
    (check,) = [c for c in KbConnectorIdentityMapping.__table__.constraints
                if c.name == "ck_kb_identity_mapping_source"]
    assert str(check.sqltext) == "mapping_source IN ('manual', 'self_link')"


# =============================================================================
# Postgres
# =============================================================================

pg = pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres; set BRUTOR_PG_TESTS=1")


def leftovers(conn) -> list:
    """The guard: every dropped object the schema still holds."""
    from sqlalchemy import text

    found = []
    columns = conn.execute(text(
        "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'"
    )).all()
    tables = {t for (t,) in conn.execute(text(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
    ))}
    found += sorted(f"table {t}" for t in tables if t.startswith("scim_"))
    for table, column in columns:
        if column in DROPPED.get(table, ()) or column.startswith("scim_") or (
            table in NO_SAML_COLUMN_ON and column.startswith("saml_")
        ):
            found.append(f"column {table}.{column}")
    return found


def _alembic(url: str, verb: str, target: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "DATABASE_URL": url}
    return subprocess.run([sys.executable, "-m", "alembic", verb, target], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=900)


def _database(prefix: str):
    from tests.admin_endpoint_harness import throwaway_pg_database

    return throwaway_pg_database(prefix)


TENANT = ("INSERT INTO tenants (id, name, display_name, primary_contact_email, settings, features, is_trial, "
          "is_default, is_active, suspended) VALUES ('r31', 'r31', 'R31', 'r31@example.com', '{}', '{}', false, "
          "false, true, false)")


def _idp(idp_id: str, protocol) -> str:
    value = "NULL" if protocol is None else f"'{protocol}'"
    return ("INSERT INTO idp_servers (id, tenant_id, name, issuer, type, discovery_cache_ttl, enabled, verified, "
            "supports_pkce, supports_refresh_tokens, supports_client_credentials, token_endpoint_auth_methods, "
            "scopes_supported, response_types_supported, grant_types_supported, protocol) VALUES "
            f"('{idp_id}', 'r31', '{idp_id}', 'https://{idp_id}.example', 'manual', 3600, true, false, true, true, "
            f"false, '[]', '[]', '[]', '[]', {value})")


@pg
class TestOnPostgres:
    @pytest.fixture(scope="class")
    def upgraded(self):
        from sqlalchemy import create_engine, text

        for url in _database("r31_leftovers_mig"):
            proc = _alembic(url, "upgrade", PREVIOUS)
            assert proc.returncode == 0, proc.stderr[-4000:]
            engine = create_engine(url, future=True)
            with engine.begin() as conn:
                conn.execute(text(TENANT))
                conn.execute(text(_idp("r31-null", None)))
                conn.execute(text(_idp("r31-oidc", "oidc")))
                conn.execute(text("UPDATE idp_servers SET saml_idp_certificate = 'SECRET-CERT-VALUE', "
                                  "saml_force_authn = true WHERE id = 'r31-null'"))
                conn.execute(text("INSERT INTO scim_tokens (id, tenant_id, name, token_hash, token_prefix) "
                                  "VALUES ('r31-scim', 'r31', 'x', 'sha256:00', 'abcd1234')"))
                conn.execute(text("UPDATE tenants SET kb_oidc_auto_derive_enabled = false WHERE id = 'r31'"))
                user = conn.execute(text(
                    "INSERT INTO end_users (tenant_id, username, password_hash, is_verified, totp_enabled, "
                    "is_active, idp_last_login) VALUES ('r31', 'u1', 'x', true, false, true, now()) RETURNING id"
                )).scalar()
                for mid, source in (("r31-m1", "oidc_claim"), ("r31-m2", "scim"), ("r31-m3", "manual"),
                                    ("r31-m4", "self_link")):
                    conn.execute(text(
                        "INSERT INTO kb_connector_identity_mappings (id, tenant_id, end_user_id, connector_type, "
                        "source_principal, mapping_source) VALUES (:id, 'r31', :u, 'slack', :id, :s)"
                    ), {"id": mid, "u": user, "s": source})
            with engine.connect() as conn:
                assert leftovers(conn) != []
            proc = _alembic(url, "upgrade", REVISION)
            assert proc.returncode == 0, proc.stderr[-4000:]
            yield engine, url, proc.stderr
            engine.dispose()

    def test_the_guard_finds_nothing_at_head(self, upgraded):
        engine, _url, _log = upgraded
        with engine.connect() as conn:
            assert leftovers(conn) == []

    def test_the_guard_finds_a_dropped_column_planted_back(self, upgraded):
        from sqlalchemy import text

        engine, _url, _log = upgraded
        conn = engine.connect()
        trans = conn.begin()
        try:
            conn.execute(text("ALTER TABLE idp_servers ADD COLUMN saml_force_authn boolean"))
            conn.execute(text("ALTER TABLE end_users ADD COLUMN scim_external_id text"))
            conn.execute(text("CREATE TABLE saml_providers (id varchar(64) PRIMARY KEY)"))
            assert sorted(leftovers(conn)) == ["column end_users.scim_external_id",
                                               "column idp_servers.saml_force_authn"]
        finally:
            trans.rollback()
            conn.close()

    def test_it_logged_counts_and_no_value(self, upgraded):
        _engine, _url, log = upgraded
        assert "r31: scim_tokens holds 1 row(s); dropped" in log
        assert "r31: idp_servers.saml_idp_certificate holds 1 value(s)" in log
        assert "r31: idp_servers.saml_force_authn holds 1 value(s)" in log
        assert "r31: idp_servers.saml_want_assertions_signed holds 0 value(s)" in log
        assert "r31: tenants.kb_oidc_auto_derive_enabled holds 1 value(s)" in log
        assert "r31: end_users.idp_last_login holds 1 value(s)" in log
        assert "holds 2 row(s); deleted" in log
        assert "r31: idp_servers.protocol: 1 NULL value(s) set to 'oidc'" in log
        assert "SECRET-CERT-VALUE" not in log

    def test_the_rows_are_kept_and_the_protocol_is_total(self, upgraded):
        from sqlalchemy import text

        engine, _url, _log = upgraded
        with engine.connect() as conn:
            assert dict(conn.execute(text("SELECT id, protocol FROM idp_servers WHERE tenant_id = 'r31'")).all()) \
                == {"r31-null": "oidc", "r31-oidc": "oidc"}
            assert sorted(conn.execute(text(
                "SELECT id, mapping_source FROM kb_connector_identity_mappings WHERE tenant_id = 'r31'"
            )).all()) == [("r31-m3", "manual"), ("r31-m4", "self_link")]
            assert conn.execute(text("SELECT count(*) FROM end_users WHERE tenant_id = 'r31'")).scalar() == 1

    @pytest.mark.parametrize("statement", [
        _idp("r31-saml", "saml"),
        _idp("r31-none", None),
        "INSERT INTO kb_connector_identity_mappings (id, tenant_id, end_user_id, connector_type, source_principal, "
        "mapping_source) SELECT 'r31-m5', 'r31', id, 'slack', 'p5', 'oidc_claim' FROM end_users WHERE username = 'u1'",
    ])
    def test_the_schema_refuses_what_was_dropped(self, upgraded, statement):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        engine, _url, _log = upgraded
        with pytest.raises(IntegrityError), engine.begin() as conn:
            conn.execute(text(statement))

    def test_an_aws_iam_row_is_still_accepted(self, upgraded):
        from sqlalchemy import text

        engine, _url, _log = upgraded
        conn = engine.connect()
        trans = conn.begin()
        try:
            conn.execute(text(_idp("r31-aws", "aws_iam").replace(
                ", protocol) VALUES", ", workload_kind, aws_server_id, protocol) VALUES"
            ).replace("'[]', 'aws_iam')", "'[]', 'aws_iam', 'srv-r31', 'aws_iam')")))
            assert conn.execute(text("SELECT protocol FROM idp_servers WHERE id = 'r31-aws'")).scalar() == "aws_iam"
        finally:
            trans.rollback()
            conn.close()

    def test_the_downgrade_gives_back_the_previous_schema_and_no_data(self, upgraded):
        """Structure only: the schema equals one built to the previous revision
        (column order apart), the dropped values stay gone, and the upgrade
        runs again. Last in the class: it leaves the database at the revision."""
        from sqlalchemy import text

        from tests.test_alembic_head_is_the_models_schema import _snapshot

        engine, url, _log = upgraded
        proc = _alembic(url, "downgrade", PREVIOUS)
        assert proc.returncode == 0, proc.stderr[-4000:]
        assert "downgrade gives back the schema only" in proc.stderr
        for reference in _database("r31_leftovers_prev"):
            assert _alembic(reference, "upgrade", PREVIOUS).returncode == 0
            before, after = _snapshot(reference), _snapshot(url)
            for kind in before:
                assert set(after[kind]) == set(before[kind]), kind
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM scim_tokens")).scalar() == 0
            assert conn.execute(text(
                "SELECT count(*) FROM idp_servers WHERE saml_idp_certificate IS NOT NULL"
            )).scalar() == 0
        proc = _alembic(url, "upgrade", REVISION)
        assert proc.returncode == 0, proc.stderr[-4000:]
        with engine.connect() as conn:
            assert leftovers(conn) == []
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == REVISION


@pg
def test_a_row_of_another_protocol_refuses_the_upgrade_and_changes_nothing():
    from sqlalchemy import create_engine, text

    for url in _database("r31_leftovers_refused"):
        assert _alembic(url, "upgrade", PREVIOUS).returncode == 0
        engine = create_engine(url, future=True)
        try:
            with engine.begin() as conn:
                conn.execute(text(TENANT))
                conn.execute(text(_idp("r31-saml", "saml")))
            proc = _alembic(url, "upgrade", REVISION)
            assert proc.returncode != 0
            assert "r31_saml_scim_leftovers refused: 1 identity provider(s)" in proc.stderr
            with engine.connect() as conn:
                assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == PREVIOUS
                assert "column idp_servers.saml_force_authn" in leftovers(conn)
                assert conn.execute(text("SELECT protocol FROM idp_servers WHERE id = 'r31-saml'")).scalar() == "saml"
        finally:
            engine.dispose()
