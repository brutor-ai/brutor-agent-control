# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The schema of proof of possession: trust bundle sources and their
snapshots, the distrust and revocation settings of a SPIFFE identity
provider, denied agent certificates, the credential binding of an agent
identity.

* `idp_servers` gains the bundle grace, the source quorum, the revocation
  mode and the distrust state of its trust domain.
* `idp_trust_bundle_sources`: one row per place a trust domain's X.509
  authorities come from (`https_web`, `https_spiffe` endpoints, a static PEM).
* `idp_trust_bundle_snapshots`: the last good bundle of an endpoint source,
  written by the core.
* `agent_certificate_denials`: certificates an administrator denied, by
  their RFC 8705 `x5t#S256` thumbprint.
* `agent_identities.credential_binding`: which credential forms
  authenticate the agent (`any`, `token`, `mtls`, `pop`).

`tests/test_alembic_head_is_the_models_schema.py` proves the revisions and
the models build the same schema. The Postgres-gated class here applies the
revision on a fresh database, its downgrade (which must restore the schema
of the revision before it, exactly), the downgrade of the chain from the
replay run contract on (the issuer signing keys' revision and this one) and
the upgrade to head again, then probes every
CHECK with a row it accepts and the rows it refuses, by constraint name.
"""

from __future__ import annotations

import importlib.util
import os
import re
from pathlib import Path

import pytest

from app.database import Base
import app.database.models  # noqa: F401  (registers every model on Base)

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a013_identity_pop"
DOWN = "fxb_kb_connector_auth_acl_spaces"
#: The revision before that: the whole chain from it to head is applied and undone.
BASE = "a010_replay_run_contract"

NEW_TABLES = (
    "idp_trust_bundle_sources",
    "idp_trust_bundle_snapshots",
    "agent_certificate_denials",
)
IDP_COLUMNS = (
    "trust_bundle_grace_s",
    "trust_bundle_quorum",
    "certificate_revocation_mode",
    "trust_bundle_distrusted_at",
    "trust_bundle_distrusted_by",
    "trust_bundle_distrust_reason",
    "trust_bundle_retrusted_at",
)
#: Every CHECK the revision adds, by table.
CHECKS = {
    "idp_servers": (
        "ck_idp_servers_trust_bundle_grace",
        "ck_idp_servers_trust_bundle_quorum",
        "ck_idp_servers_certificate_revocation_mode",
        "ck_idp_servers_trust_bundle_distrust",
    ),
    "agent_identities": ("ck_agent_identities_credential_binding",),
    "idp_trust_bundle_sources": (
        "ck_idp_trust_bundle_sources_kind",
        "ck_idp_trust_bundle_sources_shape",
        "ck_idp_trust_bundle_sources_label",
        "ck_idp_trust_bundle_sources_url",
        "ck_idp_trust_bundle_sources_endpoint_id",
        "ck_idp_trust_bundle_sources_pem",
        "ck_idp_trust_bundle_sources_bootstrap_pem",
    ),
    "idp_trust_bundle_snapshots": (
        "ck_idp_trust_bundle_snapshots_document",
        "ck_idp_trust_bundle_snapshots_sequence",
    ),
    "agent_certificate_denials": (
        "ck_agent_certificate_denials_x5t",
        "ck_agent_certificate_denials_reason",
        "ck_agent_certificate_denials_spiffe_id",
    ),
}
INDEXES = {
    "idp_trust_bundle_sources": ("uq_idp_trust_bundle_sources_url", "ix_idp_trust_bundle_sources_idp"),
    "agent_certificate_denials": ("ix_agent_certificate_denials_agent",),
}
UNIQUE_CONSTRAINTS = {
    "idp_servers": ("uq_idp_servers_tenant_id",),
    "agent_identities": ("uq_agent_identities_tenant_id",),
    "idp_trust_bundle_sources": ("uq_idp_trust_bundle_sources_tenant_id",),
    "agent_certificate_denials": ("uq_agent_certificate_denials_x5t",),
}


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_the_issuer_signing_keys(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, DOWN)
        assert _revision_path().name == f"20261122_0000_{REVISION}.py"

    def test_its_downgrade_drops_what_its_upgrade_adds_in_reverse_order(self):
        up, down = _revision_path().read_text().split("def downgrade", 1)
        made = _events(up, {
            "table": r'op\.create_table\(\s*"(\w+)"()',
            "column": r'op\.add_column\(\s*"(\w+)",\s*sa\.Column\(\s*"(\w+)"',
            "index": r'op\.create_index\(\s*"(\w+)"()',
            "constraint": r'op\.create_(?:check|unique)_constraint\(\s*"(\w+)"()',
        })
        undone = _events(down, {
            "table": r'op\.drop_table\(\s*"(\w+)"()',
            "column": r'op\.drop_column\(\s*"(\w+)",\s*"(\w+)"',
            "index": r'op\.drop_index\(\s*"(\w+)"()',
            "constraint": r'op\.drop_constraint\(\s*"(\w+)"()',
        })
        assert len(made) >= len(NEW_TABLES) + len(IDP_COLUMNS) + 1, made
        assert undone == list(reversed(made))
        assert "op.execute" not in up, "no data migration"


def _events(source: str, patterns: dict) -> list:
    """The schema operations of `source`, in the order they appear."""
    found = [
        (m.start(), kind, *m.groups())
        for kind, pattern in patterns.items()
        for m in re.finditer(pattern, source)
    ]
    return [event[1:] for event in sorted(found)]


class TestModels:
    def test_every_new_table_is_on_a_model_with_a_comment(self):
        for name in NEW_TABLES:
            table = Base.metadata.tables[name]
            assert table.comment, name
            for column in table.columns:
                assert column.comment, f"{name}.{column.name} has no comment"

    def test_the_new_columns_are_on_the_models_with_comments(self):
        idp = Base.metadata.tables["idp_servers"]
        for name in IDP_COLUMNS:
            assert idp.c[name].comment, name
        binding = Base.metadata.tables["agent_identities"].c.credential_binding
        assert binding.nullable is False and binding.comment

    def test_every_check_is_on_the_model_and_in_the_revision(self):
        source = _revision_path().read_text()
        for table, names in CHECKS.items():
            on_model = {c.name for c in Base.metadata.tables[table].constraints}
            for name in names:
                assert name in on_model, f"{name} is not on the model of {table}"
                assert f'"{name}"' in source, f"{name} is not in the revision"

    def test_the_vocabularies_travel_with_the_models(self):
        from app.database.models.agent_identity import CREDENTIAL_BINDINGS
        from app.database.models.idp_server import CERTIFICATE_REVOCATION_MODES
        from app.database.models.idp_trust_bundle_source import SOURCE_KINDS

        assert CREDENTIAL_BINDINGS == ("any", "token", "mtls", "pop")
        assert CERTIFICATE_REVOCATION_MODES == ("if_published", "require")
        assert SOURCE_KINDS == ("https_web", "https_spiffe", "pem")

    def test_an_unknown_binding_is_refused_before_the_database(self):
        from app.database.models.agent_identity import AgentIdentity

        with pytest.raises(ValueError):
            AgentIdentity(credential_binding="x509")
        assert AgentIdentity(credential_binding="pop").credential_binding == "pop"


# ── On Postgres ──────────────────────────────────────────────────────────

_SCHEMA = (
    """SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
              pg_get_expr(d.adbin, d.adrelid), col_description(c.oid, a.attnum)
         FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
         LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped""",
    """SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) FROM pg_constraint k
         JOIN pg_class c ON c.oid = k.conrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'""",
    "SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'",
    """SELECT c.relname, obj_description(c.oid, 'pg_class') FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        WHERE c.relkind = 'r'""",
)

CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
X5T = "A" * 42 + "_"


def _schema(engine) -> list:
    from sqlalchemy import text

    with engine.connect() as c:
        return [sorted(tuple(map(str, r)) for r in c.execute(text(q))) for q in _SCHEMA]


@pytest.fixture(scope="module")
def pg():
    import subprocess
    import sys

    from sqlalchemy import create_engine, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("p5_control_a011"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(verb, target):
            proc = subprocess.run(
                [sys.executable, "-m", "alembic", verb, target],
                cwd=root, env=env, capture_output=True, text=True, timeout=600,
            )
            assert proc.returncode == 0, proc.stderr[-4000:]

        engine = create_engine(url, future=True)
        alembic("upgrade", BASE)
        base = _schema(engine)
        alembic("upgrade", DOWN)
        before = _schema(engine)
        alembic("upgrade", REVISION)
        at_revision = _schema(engine)
        alembic("upgrade", "head")
        at_head = _schema(engine)
        alembic("downgrade", DOWN)
        after_downgrade = _schema(engine)
        alembic("downgrade", BASE)
        after_chain_downgrade = _schema(engine)
        alembic("upgrade", "head")
        again = _schema(engine)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES "
                "('t1','t1','T1','a@t1.example',true,false,false,false,'{}','{}'),"
                "('t2','t2','T2','a@t2.example',true,false,false,false,'{}','{}')"
            ))
            for idp, kind, domain in (
                ("idp-spiffe", "spiffe", "example.org"),
                ("idp-spiffe-2", "spiffe", "other.example"),
                ("idp-oidc", None, None),
            ):
                c.execute(
                    text(
                        "INSERT INTO idp_servers (id, tenant_id, name, issuer, type, supports_pkce, "
                        "supports_refresh_tokens, supports_client_credentials, token_endpoint_auth_methods, "
                        "scopes_supported, response_types_supported, grant_types_supported, "
                        "discovery_cache_ttl, enabled, verified, protocol, workload_kind, spiffe_trust_domain) "
                        "VALUES (:id,'t1',:id,'https://' || :id || '.example','manual',true,true,false,"
                        "'[]','[]','[]','[]',3600,true,false,'oidc',:kind,:domain)"
                    ),
                    {"id": idp, "kind": kind, "domain": domain},
                )
            c.execute(text("INSERT INTO agent_identities (id, tenant_id, name) VALUES ('agent-1','t1','a1')"))
            c.execute(text(
                "INSERT INTO idp_trust_bundle_sources (id, tenant_id, idp_server_id, kind, label, url) "
                "VALUES ('tbsrc-1','t1','idp-spiffe','https_web','primary','https://bundle.example.org/b')"
            ))
        yield {
            "engine": engine,
            "before": before,
            "at_head": at_head,
            "at_revision": at_revision,
            "after_downgrade": after_downgrade,
            "base": base,
            "after_chain_downgrade": after_chain_downgrade,
            "again": again,
        }
        engine.dispose()


def _violation(engine, sql: str, **params):
    """None when the statement succeeds (rolled back); otherwise the name of
    the constraint (or index) that refused it, or the SQLSTATE when no
    constraint is named."""
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(sql), params)
        except DBAPIError as exc:
            tx.rollback()
            diag = getattr(exc.orig, "diag", None)
            return getattr(diag, "constraint_name", None) or getattr(exc.orig, "pgcode", "error")
        tx.rollback()
        return None


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    # ── The revision itself ──────────────────────────────────────────────

    def test_the_downgrade_restores_the_schema_before_it_exactly(self, pg):
        assert pg["after_downgrade"] == pg["before"]
        # The whole chain from the replay run contract on comes off and goes
        # back on: the issuer signing keys' revision, then this one.
        assert pg["after_chain_downgrade"] == pg["base"]
        assert pg["again"] == pg["at_head"]
        # The tables it adds are exactly these, and nothing else.
        # (Against the revision itself: the revisions after it add tables of their own.)
        tables = {row[0] for row in pg["at_revision"][3]} - {row[0] for row in pg["before"][3]}
        assert tables == set(NEW_TABLES)

    def test_every_new_table_and_column_has_its_comment(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            for table in NEW_TABLES:
                assert c.execute(text("SELECT obj_description(CAST(:t AS regclass), 'pg_class')"), {"t": table}).scalar()
                rows = c.execute(text(
                    "SELECT a.attname, col_description(a.attrelid, a.attnum) FROM pg_attribute a "
                    "WHERE a.attrelid = CAST(:t AS regclass) AND a.attnum > 0 AND NOT a.attisdropped"
                ), {"t": table}).all()
                assert rows and all(comment for _n, comment in rows), (table, rows)
            for table, column in [("idp_servers", n) for n in IDP_COLUMNS] + [
                ("agent_identities", "credential_binding")
            ]:
                assert c.execute(text(
                    "SELECT col_description(CAST(:t AS regclass), a.attnum) FROM pg_attribute a "
                    "WHERE a.attrelid = CAST(:t AS regclass) AND a.attname = :c"
                ), {"t": table, "c": column}).scalar(), (table, column)

    def test_every_check_and_index_exists(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            constraints = {r[0] for r in c.execute(text("SELECT conname FROM pg_constraint"))}
            indexes = {r[0] for r in c.execute(text("SELECT indexname FROM pg_indexes"))}
        for names in list(CHECKS.values()) + list(UNIQUE_CONSTRAINTS.values()):
            assert set(names) <= constraints, set(names) - constraints
        for names in INDEXES.values():
            assert set(names) <= indexes, set(names) - indexes

    def test_the_foreign_keys_cascade(self, pg):
        from sqlalchemy import text

        expected = {
            ("idp_trust_bundle_sources", "tenants"),
            ("idp_trust_bundle_sources", "idp_servers"),
            ("idp_trust_bundle_snapshots", "tenants"),
            ("idp_trust_bundle_snapshots", "idp_trust_bundle_sources"),
            ("agent_certificate_denials", "tenants"),
            ("agent_certificate_denials", "agent_identities"),
        }
        with pg["engine"].connect() as c:
            rows = c.execute(text(
                "SELECT conrelid::regclass::text, confrelid::regclass::text, confdeltype FROM pg_constraint "
                "WHERE contype = 'f' AND conrelid::regclass::text = ANY(:t)"
            ), {"t": list(NEW_TABLES)}).all()
        # Exactly one key per parent: no single-column key beside a tenant one.
        assert sorted((a, b) for a, b, _d in rows) == sorted(expected)
        assert {d for _a, _b, d in rows} == {"c"}

    # ── idp_servers ──────────────────────────────────────────────────────

    def test_an_idp_takes_the_defaults(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            row = c.execute(text(
                "SELECT trust_bundle_grace_s, trust_bundle_quorum, certificate_revocation_mode, "
                "trust_bundle_distrusted_at, trust_bundle_retrusted_at FROM idp_servers WHERE id = 'idp-oidc'"
            )).one()
        assert tuple(row) == (14400, 1, "if_published", None, None)

    def _idp(self, pg, assignments: str, **params):
        return _violation(pg["engine"], f"UPDATE idp_servers SET {assignments} WHERE id = 'idp-spiffe'", **params)

    def test_the_grace_is_zero_to_a_day(self, pg):
        for ok in (0, 1, 86400):
            assert self._idp(pg, "trust_bundle_grace_s = :v", v=ok) is None
        for bad in (-1, 86401):
            assert self._idp(pg, "trust_bundle_grace_s = :v", v=bad) == "ck_idp_servers_trust_bundle_grace"
        assert self._idp(pg, "trust_bundle_grace_s = NULL") == "23502"

    def test_the_quorum_is_one_to_eight(self, pg):
        for ok in (1, 8):
            assert self._idp(pg, "trust_bundle_quorum = :v", v=ok) is None
        for bad in (0, 9, -1):
            assert self._idp(pg, "trust_bundle_quorum = :v", v=bad) == "ck_idp_servers_trust_bundle_quorum"

    def test_the_revocation_mode_is_if_published_or_require(self, pg):
        for ok in ("if_published", "require"):
            assert self._idp(pg, "certificate_revocation_mode = :v", v=ok) is None
        for bad in ("off", "", "REQUIRE"):
            assert self._idp(pg, "certificate_revocation_mode = :v", v=bad) == (
                "ck_idp_servers_certificate_revocation_mode"
            )

    def test_a_distrust_is_all_three_or_none(self, pg):
        ck = "ck_idp_servers_trust_bundle_distrust"
        assert self._idp(
            pg, "trust_bundle_distrusted_at = now(), trust_bundle_distrusted_by = 'admin', "
                "trust_bundle_distrust_reason = 'key compromise'"
        ) is None
        assert self._idp(
            pg, "trust_bundle_distrusted_at = now(), trust_bundle_distrusted_by = 'admin', "
                "trust_bundle_distrust_reason = :r", r="x" * 500
        ) is None
        assert self._idp(pg, "trust_bundle_distrusted_at = now()") == ck
        # No reason: refused, although char_length(NULL) BETWEEN 1 AND 500 is
        # NULL, which a CHECK would admit on its own.
        assert self._idp(pg, "trust_bundle_distrusted_at = now(), trust_bundle_distrusted_by = 'admin'") == ck
        assert self._idp(
            pg, "trust_bundle_distrusted_at = now(), trust_bundle_distrusted_by = 'admin', "
                "trust_bundle_distrust_reason = ''"
        ) == ck
        assert self._idp(pg, "trust_bundle_distrusted_by = 'admin'") == ck
        assert self._idp(pg, "trust_bundle_distrust_reason = 'why'") == ck
        assert self._idp(pg, "trust_bundle_retrusted_at = now()") is None

    # ── agent_identities.credential_binding ──────────────────────────────

    def test_the_binding_defaults_to_any_and_is_one_of_four(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            assert c.execute(text(
                "SELECT credential_binding FROM agent_identities WHERE id = 'agent-1'"
            )).scalar() == "any"
        update = "UPDATE agent_identities SET credential_binding = :v WHERE id = 'agent-1'"
        for ok in ("any", "token", "mtls", "pop"):
            assert _violation(pg["engine"], update, v=ok) is None
        for bad in ("x509", "", "POP"):
            assert _violation(pg["engine"], update, v=bad) == "ck_agent_identities_credential_binding"
        assert _violation(pg["engine"], update.replace(":v", "NULL")) == "23502"

    # ── idp_trust_bundle_sources ─────────────────────────────────────────

    def _source(self, pg, **columns):
        row = {"id": "tbsrc-x", "tenant_id": "t1", "idp_server_id": "idp-spiffe", "label": "s", **columns}
        names = ", ".join(row)
        values = ", ".join(f":{k}" for k in row)
        return _violation(pg["engine"], f"INSERT INTO idp_trust_bundle_sources ({names}) VALUES ({values})", **row)

    def test_each_kind_has_its_shape(self, pg):
        ck = "ck_idp_trust_bundle_sources_shape"
        url = "https://spire.example.org/bundle"
        eid = "spiffe://example.org/spire/server"
        assert self._source(pg, kind="https_web", url=url) is None
        assert self._source(pg, kind="https_spiffe", url=url, endpoint_spiffe_id=eid) is None
        assert self._source(pg, kind="https_spiffe", url=url, endpoint_spiffe_id=eid, bootstrap_pem=CERT) is None
        assert self._source(pg, kind="pem", pem=CERT) is None

        assert self._source(pg, kind="https_web") == ck
        assert self._source(pg, kind="https_web", url=url, endpoint_spiffe_id=eid) == ck
        assert self._source(pg, kind="https_web", url=url, bootstrap_pem=CERT) == ck
        assert self._source(pg, kind="https_web", url=url, pem=CERT) == ck
        assert self._source(pg, kind="https_spiffe", url=url) == ck
        assert self._source(pg, kind="https_spiffe", endpoint_spiffe_id=eid) == ck
        assert self._source(pg, kind="https_spiffe", url=url, endpoint_spiffe_id=eid, pem=CERT) == ck
        assert self._source(pg, kind="pem") == ck
        assert self._source(pg, kind="pem", pem=CERT, url=url) == ck
        assert self._source(pg, kind="pem", pem=CERT, endpoint_spiffe_id=eid) == ck
        assert self._source(pg, kind="pem", pem=CERT, bootstrap_pem=CERT) == ck

    def test_the_kind_is_one_of_three(self, pg):
        for bad in ("http", "file", "HTTPS_WEB"):
            assert self._source(pg, kind=bad, url="https://a.example/b") in (
                "ck_idp_trust_bundle_sources_kind", "ck_idp_trust_bundle_sources_shape",
            )
        # The kind CHECK names the vocabulary on its own: a row that would
        # pass every other rule is refused by it.
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            definition = c.execute(text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ck_idp_trust_bundle_sources_kind'"
            )).scalar()
        assert all(k in definition for k in ("https_web", "https_spiffe", "pem"))

    def test_the_label_is_one_to_a_hundred(self, pg):
        assert self._source(pg, kind="pem", pem=CERT, label="x" * 100) is None
        assert self._source(pg, kind="pem", pem=CERT, label="") == "ck_idp_trust_bundle_sources_label"
        assert self._source(pg, kind="pem", pem=CERT, label="x" * 101) == "22001"

    def test_the_url_is_https_with_no_query_fragment_or_userinfo(self, pg):
        ck = "ck_idp_trust_bundle_sources_url"
        for ok in ("https://spire.example.org/bundle", "https://10.0.0.1:8443/", "https://h/" + "a" * 2038):
            assert self._source(pg, kind="https_web", url=ok) is None, ok
        for bad in (
            "http://spire.example.org/bundle",
            "https://spire.example.org/bundle?x=1",
            "https://spire.example.org/bundle#f",
            "https://user@spire.example.org/bundle",
            "https://spire example.org/",
            "https://",
            "https://h/" + "a" * 2039,
        ):
            assert self._source(pg, kind="https_web", url=bad) == ck, bad

    def test_the_endpoint_id_is_a_spiffe_id_with_a_path(self, pg):
        ck = "ck_idp_trust_bundle_sources_endpoint_id"
        url = "https://spire.example.org/bundle"
        for ok in ("spiffe://example.org/spire/server", "spiffe://other.example/x"):
            assert self._source(pg, kind="https_spiffe", url=url, endpoint_spiffe_id=ok) is None, ok
        for bad in (
            "spiffe://Example.org/spire",
            "spiffe://example.org",
            "spiffe://example.org/",
            "spiffe://example.org/a?b",
            "spiffe://example.org/a#b",
            "spiffe://example.org/a b",
            "https://example.org/spire",
        ):
            assert self._source(pg, kind="https_spiffe", url=url, endpoint_spiffe_id=bad) == ck, bad

    @pytest.mark.parametrize("column", ["pem", "bootstrap_pem"])
    def test_a_pem_holds_certificates_and_no_private_key(self, pg, column):
        ck = f"ck_idp_trust_bundle_sources_{column}"
        if column == "pem":
            row = {"kind": "pem"}
        else:
            row = {"kind": "https_spiffe", "url": "https://s.example.org/b",
                   "endpoint_spiffe_id": "spiffe://example.org/spire/server"}
        assert self._source(pg, **row, **{column: CERT}) is None
        assert self._source(pg, **row, **{column: CERT + "x" * (262144 - len(CERT))}) is None
        for bad in (
            "",
            "not a certificate",
            CERT + "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n",
            CERT + "-----BEGIN EC PRIVATE KEY-----\n",
            CERT + "x" * (262145 - len(CERT)),
        ):
            assert self._source(pg, **row, **{column: bad}) == ck, bad[:40]

    def test_a_url_is_unique_per_idp(self, pg):
        url = "https://bundle.example.org/b"
        assert self._source(pg, kind="https_web", url=url) == "uq_idp_trust_bundle_sources_url"
        assert self._source(pg, kind="https_web", url=url, idp_server_id="idp-spiffe-2") is None
        # Sources with no URL (PEM) are not constrained by it.
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            tx = c.begin()
            for i in (1, 2):
                c.execute(text(
                    "INSERT INTO idp_trust_bundle_sources (id, tenant_id, idp_server_id, kind, label, pem) "
                    "VALUES (:id,'t1','idp-spiffe','pem','p',:pem)"
                ), {"id": f"tbsrc-pem-{i}", "pem": CERT})
            tx.rollback()

    def test_a_source_needs_its_idp_and_tenant(self, pg):
        assert self._source(pg, kind="pem", pem=CERT, idp_server_id="idp-nope") == (
            "fk_idp_trust_bundle_sources_idp"
        )
        # A tenant that does not exist owns no identity provider either: both
        # keys refuse the row, and either may be the one reported.
        assert self._source(pg, kind="pem", pem=CERT, tenant_id="t-nope") in (
            "idp_trust_bundle_sources_tenant_id_fkey", "fk_idp_trust_bundle_sources_idp",
        )

    # ── idp_trust_bundle_snapshots ───────────────────────────────────────

    def _snapshot(self, pg, **columns):
        row = {"source_id": "tbsrc-1", "tenant_id": "t1", "bundle_document": "{}",
               "fetched_at": "2026-11-22T00:00:00Z", "instance_id": "gw-a/0123456789ab", **columns}
        names = ", ".join(row)
        values = ", ".join(f":{k}" for k in row)
        return _violation(pg["engine"], f"INSERT INTO idp_trust_bundle_snapshots ({names}) VALUES ({values})", **row)

    def test_a_snapshot_document_is_two_bytes_to_a_megabyte(self, pg):
        ck = "ck_idp_trust_bundle_snapshots_document"
        assert self._snapshot(pg, bundle_document="{}") is None
        assert self._snapshot(pg, bundle_document="x" * 1048576) is None
        assert self._snapshot(pg, bundle_document="x") == ck
        assert self._snapshot(pg, bundle_document="") == ck
        assert self._snapshot(pg, bundle_document="x" * 1048577) == ck

    def test_a_snapshot_sequence_is_absent_or_not_negative(self, pg):
        ck = "ck_idp_trust_bundle_snapshots_sequence"
        for ok in (None, 0, 2**62):
            assert self._snapshot(pg, sequence=ok) is None
        assert self._snapshot(pg, sequence=-1) == ck

    def test_one_snapshot_per_source_and_it_goes_with_the_source(self, pg):
        from sqlalchemy import text

        assert self._snapshot(pg, source_id="tbsrc-nope") == "fk_idp_trust_bundle_snapshots_source"
        assert self._snapshot(pg, fetched_at=None) == "23502"
        assert self._snapshot(pg, instance_id=None) == "23502"
        with pg["engine"].connect() as c:
            tx = c.begin()
            insert = text(
                "INSERT INTO idp_trust_bundle_snapshots (source_id, tenant_id, bundle_document, fetched_at, "
                "instance_id) VALUES ('tbsrc-1','t1','{}',now(),'r')"
            )
            c.execute(insert)
            nested = c.begin_nested()
            with pytest.raises(Exception) as exc:
                c.execute(insert)
            assert exc.value.orig.diag.constraint_name == "idp_trust_bundle_snapshots_pkey"
            nested.rollback()
            c.execute(text("DELETE FROM idp_trust_bundle_sources WHERE id = 'tbsrc-1'"))
            assert c.execute(text("SELECT count(*) FROM idp_trust_bundle_snapshots")).scalar() == 0
            tx.rollback()

    def test_deleting_the_idp_deletes_its_sources(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            tx = c.begin()
            c.execute(text("DELETE FROM idp_servers WHERE id = 'idp-spiffe'"))
            assert c.execute(text("SELECT count(*) FROM idp_trust_bundle_sources")).scalar() == 0
            tx.rollback()

    # ── agent_certificate_denials ────────────────────────────────────────

    def _denial(self, pg, **columns):
        row = {"id": "certdeny-x", "tenant_id": "t1", "agent_id": "agent-1", "x5t_s256": X5T,
               "reason": "lost laptop", "created_by": "admin", **columns}
        names = ", ".join(row)
        values = ", ".join(f":{k}" for k in row)
        return _violation(pg["engine"], f"INSERT INTO agent_certificate_denials ({names}) VALUES ({values})", **row)

    def test_the_thumbprint_is_43_base64url_characters(self, pg):
        ck = "ck_agent_certificate_denials_x5t"
        for ok in (X5T, "abcdefghijklmnopqrstuvwxyz0123456789-_ABCDE"):
            assert self._denial(pg, x5t_s256=ok) is None, ok
        for bad in ("A" * 42, "A" * 42 + "+", "A" * 42 + "/", "A" * 42 + "=", "A" * 41 + " A", ""):
            assert self._denial(pg, x5t_s256=bad) == ck, bad
        assert self._denial(pg, x5t_s256="A" * 44) == "22001"

    def test_the_reason_is_one_to_five_hundred(self, pg):
        assert self._denial(pg, reason="x" * 500) is None
        assert self._denial(pg, reason="") == "ck_agent_certificate_denials_reason"
        assert self._denial(pg, reason="x" * 501) == "22001"
        assert self._denial(pg, reason=None) == "23502"
        assert self._denial(pg, created_by=None) == "23502"

    def test_the_spiffe_id_is_absent_or_a_spiffe_id(self, pg):
        ck = "ck_agent_certificate_denials_spiffe_id"
        for ok in (None, "spiffe://example.org/ns/prod/sa/agent"):
            assert self._denial(pg, spiffe_id=ok, not_after="2027-01-01T00:00:00Z") is None
        for bad in ("spiffe://example.org", "spiffe://EX/a", "https://example.org/a", "spiffe://e.org/a?b"):
            assert self._denial(pg, spiffe_id=bad) == ck, bad

    def test_a_thumbprint_is_denied_once_per_tenant_and_goes_with_the_agent(self, pg):
        from sqlalchemy import text

        assert self._denial(pg, agent_id="agent-nope") == "fk_agent_certificate_denials_agent"
        with pg["engine"].connect() as c:
            tx = c.begin()
            c.execute(text(
                "INSERT INTO agent_certificate_denials (id, tenant_id, agent_id, x5t_s256, reason, created_by) "
                "VALUES ('certdeny-1','t1','agent-1',:x,'r','admin')"
            ), {"x": X5T})
            nested = c.begin_nested()
            with pytest.raises(Exception) as exc:
                c.execute(text(
                    "INSERT INTO agent_certificate_denials (id, tenant_id, agent_id, x5t_s256, reason, created_by) "
                    "VALUES ('certdeny-2','t1','agent-1',:x,'r','admin')"
                ), {"x": X5T})
            assert exc.value.orig.diag.constraint_name == "uq_agent_certificate_denials_x5t"
            nested.rollback()
            assert c.execute(text(
                "SELECT created_at IS NOT NULL FROM agent_certificate_denials WHERE id = 'certdeny-1'"
            )).scalar()
            c.execute(text("DELETE FROM agent_identities WHERE id = 'agent-1'"))
            assert c.execute(text("SELECT count(*) FROM agent_certificate_denials")).scalar() == 0
            tx.rollback()

    # ── Tenant consistency ───────────────────────────────────────────────
    # A row and the row it belongs to are in one tenant: the foreign keys
    # name the tenant with the parent's id, so a row that claims another
    # tenant's parent is refused by the database, whatever the code does.

    def test_a_source_belongs_to_an_idp_of_its_own_tenant(self, pg):
        assert self._source(pg, kind="pem", pem=CERT, tenant_id="t2") == "fk_idp_trust_bundle_sources_idp"
        assert self._source(pg, kind="pem", pem=CERT, tenant_id="t1") is None

    def test_a_snapshot_belongs_to_a_source_of_its_own_tenant(self, pg):
        assert self._snapshot(pg, tenant_id="t2") == "fk_idp_trust_bundle_snapshots_source"
        assert self._snapshot(pg, tenant_id="t1") is None

    def test_a_denial_belongs_to_an_agent_of_its_own_tenant(self, pg):
        assert self._denial(pg, tenant_id="t2") == "fk_agent_certificate_denials_agent"
        assert self._denial(pg, tenant_id="t1") is None

    def test_an_idp_cannot_move_to_another_tenant_under_its_sources(self, pg):
        assert _violation(
            pg["engine"], "UPDATE idp_servers SET tenant_id = 't2' WHERE id = 'idp-spiffe'"
        ) == "fk_idp_trust_bundle_sources_idp"

    def test_the_tenant_keys_are_unique_and_the_foreign_keys_cascade(self, pg):
        from sqlalchemy import text

        with pg["engine"].connect() as c:
            rows = c.execute(text(
                "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = ANY(:n)"
            ), {"n": [
                "uq_idp_servers_tenant_id", "uq_agent_identities_tenant_id", "uq_idp_trust_bundle_sources_tenant_id",
                "fk_idp_trust_bundle_sources_idp", "fk_idp_trust_bundle_snapshots_source",
                "fk_agent_certificate_denials_agent",
            ]}).all()
        got = dict(rows)
        assert got == {
            "uq_idp_servers_tenant_id": "UNIQUE (tenant_id, id)",
            "uq_agent_identities_tenant_id": "UNIQUE (tenant_id, id)",
            "uq_idp_trust_bundle_sources_tenant_id": "UNIQUE (tenant_id, id)",
            "fk_idp_trust_bundle_sources_idp":
                "FOREIGN KEY (tenant_id, idp_server_id) REFERENCES idp_servers(tenant_id, id) ON DELETE CASCADE",
            "fk_idp_trust_bundle_snapshots_source":
                "FOREIGN KEY (tenant_id, source_id) REFERENCES idp_trust_bundle_sources(tenant_id, id) ON DELETE CASCADE",
            "fk_agent_certificate_denials_agent":
                "FOREIGN KEY (tenant_id, agent_id) REFERENCES agent_identities(tenant_id, id) ON DELETE CASCADE",
        }
