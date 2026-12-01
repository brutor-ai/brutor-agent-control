# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity presets' schema: the revision after the identity floor, and the models.

Workload issuer presets on `idp_servers` (the kind, the SPIFFE trust domain,
the lifetime ceiling, the AWS server id), claim pinning on agent identities,
network-bound and rotated API keys with the network they were last used
from, the tenant's "network-bound keys accepted in production" setting, gate
exceptions kept as evidence, and the per-tenant keys that sign Brutor tokens.

`tests/test_alembic_head_is_the_models_schema.py` proves on Postgres that the
revisions and the models build the same schema; this file pins what that
schema must hold, so a change to both sides at once is still caught. The
Postgres-gated class at the end applies the revision and its downgrade on a
fresh database and probes every CHECK with rows it must refuse.
"""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

import pytest
from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB

from app.database.models.agent_identity import AgentIdentity
from app.database.models.api_key import APIKey
from app.database.models.idp_server import IdPServer
from app.database.models.tenant import Tenant

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a002_identity_presets"

WORKLOAD_KINDS = ("spiffe", "kubernetes", "github_actions", "gcp", "entra", "aws_iam", "generic_oidc")

# model -> column -> (type, length or None)
NEW_COLUMNS = {
    IdPServer: {
        "workload_kind": (String, 32),
        "spiffe_trust_domain": (String, 255),
        "max_token_lifetime_s": (Integer, None),
        "aws_server_id": (String, 255),
    },
    AgentIdentity: {"required_claims": (JSONB, None)},
    APIKey: {
        "allowed_cidrs": (JSONB, None),
        "rotated_from_id": (String, 255),
        "rotation_overlap_until": (DateTime, None),
        "last_used_ip": (String, 45),
        "last_used_network": (String, 64),
    },
    Tenant: {"network_bound_keys_in_production": (JSONB, None)},
}

NEW_CHECKS = {
    IdPServer: (
        "ck_idp_servers_workload_kind",
        "ck_idp_servers_spiffe_trust_domain",
        "ck_idp_servers_aws_server_id",
        "ck_idp_servers_max_token_lifetime",
    ),
    AgentIdentity: ("ck_agent_identities_required_claims",),
    APIKey: ("ck_api_keys_allowed_cidrs", "ck_api_keys_not_own_successor"),
    Tenant: ("ck_tenants_network_bound_keys",),
}

NEW_INDEXES = {
    IdPServer: ("uq_idp_servers_tenant_aws_server_id", "uq_idp_servers_tenant_trust_domain"),
    APIKey: ("uq_api_keys_rotated_from",),
}

# table -> column -> (type, length or None, nullable)
GATE_EXCEPTIONS = {
    "id": (String, 64, False),
    "tenant_id": (String, 255, False),
    "ai_system_id": (String, 255, False),
    "requirement": (String, 64, False),
    "granted_level": (String, 16, False),
    "justification": (Text, None, False),
    "granted_by": (String, 255, False),
    "granted_by_id": (String, 255, True),
    "granted_at": (DateTime, None, False),
    "expires_at": (DateTime, None, False),
    "revoked_at": (DateTime, None, True),
    "revoked_by": (String, 255, True),
    "reminded_at": (DateTime, None, True),
}
TOKEN_KEYS = {
    "id": (String, 64, False),
    "tenant_id": (String, 255, False),
    "kid": (String, 64, False),
    "algorithm": (String, 8, False),
    "public_jwk": (JSONB, None, False),
    "private_key_encrypted": (Text, None, False),
    "status": (String, 16, False),
    "created_at": (DateTime, None, False),
    "retire_after": (DateTime, None, True),
    "retired_at": (DateTime, None, True),
}


def _revision_path() -> Path:
    found = sorted(VERSIONS.glob(f"*_0000_{REVISION}.py"))
    assert len(found) == 1, f"expected one {REVISION} revision, found {found}"
    return found[0]


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sections() -> tuple[str, str]:
    up, down = _revision_path().read_text().split("def downgrade", 1)
    return up, down


def _constraint(table, name: str):
    found = [c for c in table.constraints if c.name == name]
    assert len(found) == 1, f"{table.name} has no constraint {name}"
    return found[0]


def _check(table, name: str) -> str:
    found = _constraint(table, name)
    assert isinstance(found, CheckConstraint), name
    return re.sub(r"\s+", " ", str(found.sqltext))


def _index(table, name: str) -> Index:
    found = [i for i in table.indexes if i.name == name]
    assert len(found) == 1, f"{table.name} has no index {name}"
    return found[0]


def _where(index: Index) -> str:
    return str(index.dialect_options["postgresql"]["where"]).replace(" ", "")


def _table(name: str):
    from app.database import Base
    import app.database.models  # noqa: F401

    assert name in Base.metadata.tables, f"no model declares {name}"
    return Base.metadata.tables[name]


class TestRevision:
    def test_it_follows_the_identity_floor(self):
        rev = _revision()
        assert rev.revision == REVISION
        assert rev.down_revision == "a001_identity_floor"
        assert len(rev.revision) <= 32

    def test_it_migrates_no_data(self):
        up, _ = _sections()
        for verb in ("UPDATE ", "INSERT ", "DELETE "):
            assert verb not in up.upper().replace("ON DELETE", ""), verb

    def test_every_new_column_is_added_and_dropped(self):
        up, down = _sections()
        for model, columns in NEW_COLUMNS.items():
            table = model.__tablename__
            for name in columns:
                assert re.search(rf"add_column\(\s*['\"]{table}['\"].*?['\"]{name}['\"]", up, re.S), (table, name)
                assert re.search(rf"drop_column\(\s*['\"]{table}['\"],\s*['\"]{name}['\"]", down), (table, name)

    def test_every_new_table_is_created_and_dropped(self):
        up, down = _sections()
        for table in ("ai_system_gate_exceptions", "brutor_token_keys"):
            assert re.search(rf"create_table\(\s*['\"]{table}['\"]", up), table
            assert re.search(rf"drop_table\(\s*['\"]{table}['\"]", down), table

    def test_every_new_constraint_and_index_is_created_and_dropped(self):
        up, down = _sections()
        for names in (*NEW_CHECKS.values(), *NEW_INDEXES.values()):
            for name in names:
                assert name in up, name
                assert name in down, name
        assert "fk_api_keys_rotated_from_id" in up and "fk_api_keys_rotated_from_id" in down

    def test_the_downgrade_drops_the_tables_in_reverse_order(self):
        up, down = _sections()
        assert up.index("ai_system_gate_exceptions") < up.index("brutor_token_keys")
        assert down.index("brutor_token_keys") < down.index("ai_system_gate_exceptions")


class TestColumns:
    def test_the_new_columns_are_nullable_without_a_default_and_commented(self):
        for model, columns in NEW_COLUMNS.items():
            for name, (kind, length) in columns.items():
                column = model.__table__.c[name]
                assert isinstance(column.type, kind), (model.__tablename__, name, column.type)
                if length is not None:
                    assert column.type.length == length, (model.__tablename__, name)
                assert column.nullable, (model.__tablename__, name)
                assert column.server_default is None and column.default is None, (model.__tablename__, name)
                assert column.comment, (model.__tablename__, name)

    def test_the_overlap_end_is_a_timestamp_with_a_time_zone(self):
        assert APIKey.__table__.c["rotation_overlap_until"].type.timezone

    def test_a_key_names_the_key_it_succeeded(self):
        fk = _constraint(APIKey.__table__, "fk_api_keys_rotated_from_id")
        assert isinstance(fk, ForeignKeyConstraint)
        assert [c.name for c in fk.columns] == ["rotated_from_id"]
        assert fk.referred_table.name == "api_keys"
        assert fk.ondelete == "SET NULL"

    @pytest.mark.parametrize(
        "table,columns",
        [("ai_system_gate_exceptions", GATE_EXCEPTIONS), ("brutor_token_keys", TOKEN_KEYS)],
    )
    def test_the_new_tables(self, table, columns):
        t = _table(table)
        assert set(t.c.keys()) == set(columns), table
        for name, (kind, length, nullable) in columns.items():
            column = t.c[name]
            assert isinstance(column.type, kind), (table, name, column.type)
            if length is not None:
                assert column.type.length == length, (table, name)
            if isinstance(column.type, DateTime):
                assert column.type.timezone, (table, name)
            assert column.nullable is nullable, (table, name)
            assert column.comment, (table, name)
        assert [c.name for c in t.primary_key.columns] == ["id"]

    @pytest.mark.parametrize("table", ["ai_system_gate_exceptions", "brutor_token_keys"])
    def test_the_new_tables_belong_to_a_tenant(self, table):
        t = _table(table)
        (fk,) = [fk for fk in t.foreign_keys if fk.parent.name == "tenant_id"]
        assert fk.column.table.name == "tenants" and fk.ondelete == "CASCADE"

    def test_an_exception_belongs_to_its_ai_system(self):
        t = _table("ai_system_gate_exceptions")
        (fk,) = [fk for fk in t.foreign_keys if fk.parent.name == "ai_system_id"]
        assert fk.column.table.name == "resource_groups" and fk.ondelete == "CASCADE"

    def test_the_creation_times_default_to_now(self):
        for table, column in (("ai_system_gate_exceptions", "granted_at"), ("brutor_token_keys", "created_at")):
            default = _table(table).c[column].server_default
            assert default is not None and "now()" in str(default.arg).lower(), (table, column)


class TestChecks:
    def test_the_workload_kinds(self):
        sql = _check(IdPServer.__table__, "ck_idp_servers_workload_kind")
        assert sql.startswith("workload_kind IS NULL OR workload_kind IN")
        assert set(re.findall(r"'([a-z_]+)'", sql)) == set(WORKLOAD_KINDS)

    def test_a_trust_domain_exactly_for_spiffe(self):
        sql = _check(IdPServer.__table__, "ck_idp_servers_spiffe_trust_domain")
        assert "COALESCE(workload_kind = 'spiffe', false) = (spiffe_trust_domain IS NOT NULL)" in sql
        assert "'^[a-z0-9._-]{1,255}$'" in sql

    def test_a_server_id_exactly_for_aws_iam(self):
        sql = _check(IdPServer.__table__, "ck_idp_servers_aws_server_id")
        assert "COALESCE(workload_kind = 'aws_iam', false) = (aws_server_id IS NOT NULL)" in sql
        assert "COALESCE(workload_kind = 'aws_iam', false) = COALESCE(protocol = 'aws_iam', false)" in sql
        assert "'^[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}$'" in sql

    def test_the_lifetime_ceiling(self):
        sql = _check(IdPServer.__table__, "ck_idp_servers_max_token_lifetime")
        assert "workload_kind IS DISTINCT FROM 'aws_iam'" in sql
        assert "BETWEEN 60 AND 3600" in sql and "BETWEEN 60 AND 86400" in sql
        assert "workload_kind = 'entra'" in sql

    def test_required_claims_is_an_object(self):
        sql = _check(AgentIdentity.__table__, "ck_agent_identities_required_claims")
        assert sql == "required_claims IS NULL OR jsonb_typeof(required_claims) = 'object'"

    def test_allowed_cidrs_is_a_list_of_one_to_twenty(self):
        sql = _check(APIKey.__table__, "ck_api_keys_allowed_cidrs")
        assert "jsonb_typeof(allowed_cidrs) = 'array'" in sql
        assert "jsonb_array_length(allowed_cidrs) BETWEEN 1 AND 20" in sql

    def test_a_key_is_not_its_own_successor(self):
        assert _check(APIKey.__table__, "ck_api_keys_not_own_successor") == (
            "rotated_from_id IS NULL OR rotated_from_id <> id"
        )

    def test_the_tenant_setting_is_an_object(self):
        assert _check(Tenant.__table__, "ck_tenants_network_bound_keys") == (
            "network_bound_keys_in_production IS NULL "
            "OR jsonb_typeof(network_bound_keys_in_production) = 'object'"
        )

    def test_the_gate_exception_checks(self):
        t = _table("ai_system_gate_exceptions")
        assert _check(t, "ck_gate_exceptions_requirement") == "requirement = 'workload_identity_enforced'"
        assert _check(t, "ck_gate_exceptions_level") == "granted_level = 'bound_key'"
        assert _check(t, "ck_gate_exceptions_justification") == "char_length(justification) BETWEEN 20 AND 4000"
        assert _check(t, "ck_gate_exceptions_window") == (
            "expires_at > granted_at AND expires_at <= granted_at + interval '180 days'"
        )

    def test_the_token_key_checks(self):
        t = _table("brutor_token_keys")
        assert set(re.findall(r"'([A-Za-z0-9]+)'", _check(t, "ck_brutor_token_keys_algorithm"))) == {"ES256", "EdDSA"}
        sql = _check(t, "ck_brutor_token_keys_status")
        assert set(re.findall(r"'([a-z]+)'", sql)) == {"active", "retiring", "retired"}
        assert "status <> 'retiring' OR retire_after IS NOT NULL" in sql


class TestIndexes:
    def test_one_aws_server_id_per_tenant(self):
        index = _index(IdPServer.__table__, "uq_idp_servers_tenant_aws_server_id")
        assert index.unique and [c.name for c in index.columns] == ["tenant_id", "aws_server_id"]
        assert _where(index) == "aws_server_idISNOTNULL"

    def test_one_spiffe_issuer_per_trust_domain_and_tenant(self):
        index = _index(IdPServer.__table__, "uq_idp_servers_tenant_trust_domain")
        assert index.unique and [c.name for c in index.columns] == ["tenant_id", "spiffe_trust_domain"]
        assert _where(index) == "spiffe_trust_domainISNOTNULL"

    def test_one_successor_per_key(self):
        index = _index(APIKey.__table__, "uq_api_keys_rotated_from")
        assert index.unique and [c.name for c in index.columns] == ["rotated_from_id"]
        assert _where(index) == "rotated_from_idISNOTNULL"

    def test_the_exceptions_of_a_system_by_expiry(self):
        index = _index(_table("ai_system_gate_exceptions"), "ix_gate_exceptions_system")
        assert not index.unique
        assert [c.name for c in index.columns] == ["tenant_id", "ai_system_id", "expires_at"]

    def test_one_kid_per_tenant_and_one_active_key(self):
        t = _table("brutor_token_keys")
        kid = _constraint(t, "uq_brutor_token_keys_kid") if any(
            c.name == "uq_brutor_token_keys_kid" for c in t.constraints
        ) else _index(t, "uq_brutor_token_keys_kid")
        assert [c.name for c in kid.columns] == ["tenant_id", "kid"]
        active = _index(t, "uq_brutor_token_keys_active")
        assert active.unique and [c.name for c in active.columns] == ["tenant_id"]
        assert _where(active) == "status='active'"


# ---------------------------------------------------------------------------
# On Postgres: the revision applies and reverts, and every CHECK refuses
# ---------------------------------------------------------------------------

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

    gen = throwaway_pg_database("a002")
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


#: A row each CHECK probe starts from; a probe overrides the members it tests.
VALID = {
    "idp_servers": {"id": "'i-probe'", "name": "'probe'", "issuer": "'https://probe.example'", "type": "'manual'"},
    "agent_identities": {"id": "'a-probe'", "name": "'probe'", "required_claims": "'{\"repository\": \"acme/x\"}'::jsonb"},
    "api_keys": {"id": "'k-probe'", "name": "'probe'", "allowed_cidrs": "'[\"10.1.2.0/24\"]'::jsonb"},
    "tenants": {"id": "'t-probe'", "name": "'t-probe'", "network_bound_keys_in_production": "'{}'::jsonb"},
    "ai_system_gate_exceptions": {
        "id": "'e-probe'", "ai_system_id": "'g1'", "requirement": "'workload_identity_enforced'",
        "granted_level": "'bound_key'", "justification": "'the vendor ships workload identity in Q3'",
        "granted_by": "'admin'", "expires_at": "now() + interval '180 days'",
    },
    "brutor_token_keys": {
        "id": "'b-probe'", "kid": "'kid-probe'", "algorithm": "'ES256'", "public_jwk": "'{}'::jsonb",
        "private_key_encrypted": "'x'", "status": "'active'",
    },
}

_DUMMY = {
    "character varying": "'x'", "text": "'x'", "integer": "0", "bigint": "0", "smallint": "0",
    "boolean": "false", "json": "'[]'::json", "jsonb": "'[]'::jsonb", "double precision": "0",
    "numeric": "0", "timestamp with time zone": "now()", "timestamp without time zone": "now()",
}


def _insert(conn, table: str, values: dict) -> None:
    """INSERT `values` (SQL literals), filling every other NOT NULL column without a
    default with a dummy of its type, and `tenant_id` with the seeded tenant."""
    from sqlalchemy import text

    rows = conn.execute(text(
        "SELECT column_name, data_type FROM information_schema.columns "
        "WHERE table_schema = 'public' AND table_name = :t AND is_nullable = 'NO' AND column_default IS NULL"
    ), {"t": table}).all()
    values = dict(values)
    if table != "tenants":
        values.setdefault("tenant_id", "'t1'")
    for column, kind in rows:
        values.setdefault(column, _DUMMY[kind])
    columns = ", ".join(values)
    conn.execute(text(f"INSERT INTO {table} ({columns}) VALUES ({', '.join(values.values())})"))


def _seed(conn) -> None:
    """The tenant `t1` and its group `g1`, which every probe row belongs to."""
    from sqlalchemy import text

    if conn.execute(text("SELECT 1 FROM tenants WHERE id = 't1'")).first() is None:
        _insert(conn, "tenants", {"id": "'t1'", "name": "'t1'"})
    if conn.execute(text("SELECT 1 FROM resource_groups WHERE id = 'g1'")).first() is None:
        _insert(conn, "resource_groups", {"id": "'g1'", "name": "'g1'"})


@pg
class TestOnPostgres:
    def test_the_revision_downgrades_and_upgrades_again(self, migrated):
        from sqlalchemy import create_engine, inspect

        url, alembic = migrated
        alembic("a001_identity_floor", "downgrade")
        engine = create_engine(url)
        try:
            insp = inspect(engine)
            assert "brutor_token_keys" not in insp.get_table_names()
            assert "ai_system_gate_exceptions" not in insp.get_table_names()
            assert "workload_kind" not in {c["name"] for c in insp.get_columns("idp_servers")}
            assert "allowed_cidrs" not in {c["name"] for c in insp.get_columns("api_keys")}
        finally:
            engine.dispose()
        alembic("head")
        engine = create_engine(url)
        try:
            insp = inspect(engine)
            assert "brutor_token_keys" in insp.get_table_names()
            assert "workload_kind" in {c["name"] for c in insp.get_columns("idp_servers")}
        finally:
            engine.dispose()

    @pytest.mark.parametrize(
        "table,values,refused",
        [
            ("idp_servers", {"workload_kind": "'saml'"}, "ck_idp_servers_workload_kind"),
            ("idp_servers", {"workload_kind": "'spiffe'"}, "ck_idp_servers_spiffe_trust_domain"),
            ("idp_servers", {"workload_kind": "'spiffe'", "spiffe_trust_domain": "'Example.org'"},
             "ck_idp_servers_spiffe_trust_domain"),
            ("idp_servers", {"workload_kind": "'kubernetes'", "spiffe_trust_domain": "'example.org'"},
             "ck_idp_servers_spiffe_trust_domain"),
            ("idp_servers", {"protocol": "'aws_iam'", "workload_kind": "'aws_iam'"}, "ck_idp_servers_aws_server_id"),
            ("idp_servers", {"protocol": "'oidc'", "workload_kind": "'aws_iam'", "aws_server_id": "'brutor:t1:3fa9c2d1'"},
             "ck_idp_servers_aws_server_id"),
            ("idp_servers", {"protocol": "'aws_iam'", "workload_kind": "'aws_iam'", "aws_server_id": "'-bad'"},
             "ck_idp_servers_aws_server_id"),
            ("idp_servers", {"protocol": "'aws_iam'"}, "ck_idp_servers_aws_server_id"),
            ("idp_servers", {"workload_kind": "'kubernetes'", "max_token_lifetime_s": "59"},
             "ck_idp_servers_max_token_lifetime"),
            ("idp_servers", {"workload_kind": "'kubernetes'", "max_token_lifetime_s": "3601"},
             "ck_idp_servers_max_token_lifetime"),
            ("idp_servers", {"workload_kind": "'entra'", "max_token_lifetime_s": "86401"},
             "ck_idp_servers_max_token_lifetime"),
            ("idp_servers", {"protocol": "'aws_iam'", "workload_kind": "'aws_iam'",
                             "aws_server_id": "'brutor:t1:3fa9c2d1'", "max_token_lifetime_s": "900"},
             "ck_idp_servers_max_token_lifetime"),
            ("agent_identities", {"required_claims": "'[1]'::jsonb"}, "ck_agent_identities_required_claims"),
            ("api_keys", {"allowed_cidrs": "'[]'::jsonb"}, "ck_api_keys_allowed_cidrs"),
            ("api_keys", {"allowed_cidrs": "'\"10.0.0.0/8\"'::jsonb"}, "ck_api_keys_allowed_cidrs"),
            ("api_keys", {"allowed_cidrs": "(SELECT jsonb_agg(i) FROM generate_series(1, 21) i)"},
             "ck_api_keys_allowed_cidrs"),
            ("api_keys", {"id": "'k-self'", "rotated_from_id": "'k-self'"}, "ck_api_keys_not_own_successor"),
            ("tenants", {"network_bound_keys_in_production": "'[28]'::jsonb"}, "ck_tenants_network_bound_keys"),
            ("ai_system_gate_exceptions", {"requirement": "'other'"}, "ck_gate_exceptions_requirement"),
            ("ai_system_gate_exceptions", {"granted_level": "'key'"}, "ck_gate_exceptions_level"),
            ("ai_system_gate_exceptions", {"justification": "'too short'"}, "ck_gate_exceptions_justification"),
            ("ai_system_gate_exceptions", {"expires_at": "now() + interval '181 days'"}, "ck_gate_exceptions_window"),
            ("ai_system_gate_exceptions", {"expires_at": "now() - interval '1 second'"}, "ck_gate_exceptions_window"),
            ("brutor_token_keys", {"algorithm": "'HS256'"}, "ck_brutor_token_keys_algorithm"),
            ("brutor_token_keys", {"status": "'revoked'"}, "ck_brutor_token_keys_status"),
            ("brutor_token_keys", {"status": "'retiring'"}, "ck_brutor_token_keys_status"),
        ],
    )
    def test_every_check_refuses(self, migrated, table, values, refused):
        from sqlalchemy import create_engine
        from sqlalchemy.exc import IntegrityError

        url, _ = migrated
        engine = create_engine(url)
        try:
            with engine.connect() as conn:
                _seed(conn)
                with pytest.raises(IntegrityError) as raised:
                    with conn.begin_nested():
                        _insert(conn, table, {**VALID[table], **values})
                assert refused in str(raised.value), str(raised.value)[:500]
                conn.rollback()
        finally:
            engine.dispose()

    @pytest.mark.parametrize("table", sorted(VALID))
    def test_the_valid_row_of_each_probe_is_accepted(self, migrated, table):
        """Not vacuous: the row each CHECK probe starts from is accepted as it is."""
        from sqlalchemy import create_engine

        url, _ = migrated
        engine = create_engine(url)
        try:
            with engine.connect() as conn:
                _seed(conn)
                _insert(conn, table, VALID[table])
                conn.rollback()
        finally:
            engine.dispose()

    def test_one_active_signing_key_per_tenant(self, migrated):
        from sqlalchemy import create_engine, text
        from sqlalchemy.exc import IntegrityError

        url, _ = migrated
        engine = create_engine(url)
        insert = ("INSERT INTO brutor_token_keys (id, tenant_id, kid, algorithm, public_jwk, private_key_encrypted, "
                  "status, retire_after) VALUES (:id, 't1', :kid, 'ES256', '{}'::jsonb, 'x', :status, :after)")
        try:
            with engine.connect() as conn:
                _seed(conn)
                conn.execute(text(insert), {"id": "b1", "kid": "k1", "status": "active", "after": None})
                conn.execute(text(insert), {"id": "b2", "kid": "k2", "status": "retiring",
                                            "after": "2099-01-01T00:00:00Z"})
                with pytest.raises(IntegrityError, match="uq_brutor_token_keys_active"):
                    with conn.begin_nested():
                        conn.execute(text(insert), {"id": "b3", "kid": "k3", "status": "active", "after": None})
                with pytest.raises(IntegrityError, match="uq_brutor_token_keys_kid"):
                    with conn.begin_nested():
                        conn.execute(text(insert), {"id": "b4", "kid": "k1", "status": "retired", "after": None})
                conn.rollback()
        finally:
            engine.dispose()
