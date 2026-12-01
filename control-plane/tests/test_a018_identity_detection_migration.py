# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity detection and partners in the schema.

* `proxy_logs` carries the client address's network, its class and label;
  the class is one of six and is set exactly when the network is, except on
  an erased row (erasure clears the network and keeps the class). The three
  are outside the audit chain.
* The detector's cursor also records how far it read the audit log.
* An Inbox item names who raised it (NULL or `external:<source_name>`), and
  only a partner item can be exempt from health.
* An integration source holds a partner's trust policy within bounds; an
  integration credential carries exactly its method's fields, expires within
  its method's ceiling, and a suspension or revocation is whole; a partner
  token is used once; an external finding is unique per source and partner
  id, with bounded severities and confidence.
* An export destination with the abuse-detection preset has no allow-list,
  and only it has an address hash key.

`tests/test_alembic_head_is_the_models_schema.py` proves the revision and the
models build the same schema; the Postgres-gated class applies the revision to
a fresh database, downgrades it to the previous revision, applies it again,
and probes each rule.
"""

from __future__ import annotations

import importlib.util
import itertools
import os
from pathlib import Path

import pytest

from app.constants.integrations import FINDING_KINDS, INTEGRATION_AUTH_METHODS
from app.database.models.ai_system_drift import DRIFT_CLASSES
from app.database.models.assurance_inbox import INBOX_CATEGORIES, AssuranceInboxItem
from app.database.models.audit_export_destination import AuditExportDestination
from app.database.models.credential_sighting import IdentityDetectionCursor
from app.database.models.external_finding import ExternalFinding
from app.database.models.integration_credential import IntegrationCredential
from app.database.models.integration_source import IntegrationSource
from app.database.models.integration_token_use import IntegrationTokenUse
from app.database.models.proxy_log import ProxyLog

VERSIONS = Path(__file__).resolve().parents[1] / "alembic" / "versions"
REVISION = "a018_identity_detection"
PREVIOUS = "a017_tool_prices"

ADDED_COLUMNS = {
    "proxy_logs": {"source_network", "network_class", "network_label"},
    "ai_system_runs": {"source_network_count"},
    "identity_detection_cursors": {"logs_cursor", "rescanned_at"},
    "assurance_inbox_items": {"source", "health_exempt"},
    "audit_export_destinations": {"preset", "address_hmac_key_encrypted"},
}
NEW_TABLES = ("integration_sources", "integration_credentials", "integration_token_uses", "external_findings")


def _revision_path() -> Path:
    (path,) = VERSIONS.glob(f"*_{REVISION}.py")
    return path


def _revision():
    spec = importlib.util.spec_from_file_location(REVISION, _revision_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRevision:
    def test_it_follows_tool_prices(self):
        module = _revision()
        assert (module.revision, module.down_revision) == (REVISION, PREVIOUS)
        assert len(module.revision) == 23

    def test_the_chain_stays_single_headed_through_it(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        config = Config(str(VERSIONS.parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(VERSIONS.parent))
        (head,) = ScriptDirectory.from_config(config).get_heads()
        script = ScriptDirectory.from_config(config)
        assert REVISION in {r.revision for r in script.iterate_revisions(head, "base")}

    def test_it_migrates_no_data(self):
        text = _revision_path().read_text()
        for verb in ("op.execute", "op.bulk_insert", "INSERT INTO", "UPDATE "):
            assert verb not in text, verb

    def test_its_downgrade_reverses_the_upgrade(self):
        up, down = _revision_path().read_text().split("def upgrade", 1)[1].split("def downgrade", 1)
        names = [
            "ck_proxy_logs_network_class", "ck_proxy_logs_network_pair", "ix_proxy_logs_below_policy",
            "source_network_count", "logs_cursor", "rescanned_at",
            "ck_inbox_source", "ck_inbox_health_exempt_external", "ix_inbox_source_open",
            *NEW_TABLES,
            "ck_audit_export_preset", "ck_audit_export_preset_or_allowlist", "ck_audit_export_hmac_needs_preset",
        ]

        def order(body):
            for name in names:
                assert f'"{name}"' in body, name
            return sorted(names, key=lambda n: body.index(f'"{n}"'))

        assert order(up) == names
        assert order(down) == list(reversed(names))

    def test_the_vocabularies_are_the_constants(self):
        module = _revision()
        from app.database.models.integration_source import DEFAULT_ALLOWED_KINDS_SQL

        assert module.FINDING_KINDS == DEFAULT_ALLOWED_KINDS_SQL
        assert DEFAULT_ALLOWED_KINDS_SQL == "'" + ",".join(f'"{k}"' for k in FINDING_KINDS).join("[]") + "'"
        assert list(FINDING_KINDS) == sorted(FINDING_KINDS)
        assert INTEGRATION_AUTH_METHODS == ("oidc", "mtls", "secret")


class TestModel:
    def test_the_vocabularies(self):
        assert "identity" in DRIFT_CLASSES
        assert {"external_finding", "integration", "identity"} <= set(INBOX_CATEGORIES)
        assert all(len(c) <= 32 for c in INBOX_CATEGORIES)

    def test_the_network_columns_are_outside_the_chain(self):
        from app.services.audit_chain_canonical import CHAIN_EXCLUDED_COLUMNS, V6_FIELDS

        assert CHAIN_EXCLUDED_COLUMNS["source_network"] == "ErasableIdentifier"
        assert CHAIN_EXCLUDED_COLUMNS["network_class"] == "Label"
        assert CHAIN_EXCLUDED_COLUMNS["network_label"] == "Label"
        assert not {"source_network", "network_class", "network_label"} & set(V6_FIELDS)

    @pytest.mark.parametrize(("table", "columns"), sorted(ADDED_COLUMNS.items()))
    def test_every_added_column_has_a_comment(self, table, columns):
        from app.database import Base

        for name in columns:
            assert Base.metadata.tables[table].c[name].comment, (table, name)

    def test_to_dicts(self):
        row = ProxyLog(id="pl-1", tenant_id="t1", proxy_type="mcp", source_network="203.0.113.0/24",
                       network_class="other", network_label="as64500:DE").to_dict()
        assert (row["source_network"], row["network_class"], row["network_label"]) == (
            "203.0.113.0/24", "other", "as64500:DE")
        item = AssuranceInboxItem(id="inbox-1", tenant_id="t1", category="external_finding", severity="warning",
                                  fingerprint="f", title="t", source="external:acme", health_exempt=True).to_dict()
        assert (item["source"], item["health_exempt"]) == ("external:acme", True)
        dest = AuditExportDestination(id="d1", tenant_id="t1", name="n", destination_type="webhook",
                                      preset="abuse_detection", address_hmac_key_encrypted="gAAAA").to_dict()
        assert dest["preset"] == "abuse_detection" and dest["has_address_hmac_key"] is True
        assert "address_hmac_key_encrypted" not in dest
        cred = IntegrationCredential(id="int-1", tenant_id="t1", name="n", source_name="acme",
                                     auth_method="secret", key_hash="h" * 64, key_prefix="brutor_int_abcdef",
                                     scope="findings:write", created_by="admin").to_dict()
        assert "key_hash" not in cred and "previous_key_hash" not in cred
        assert cred["key_prefix"] == "brutor_int_abcdef"
        assert IntegrationSource(tenant_id="t1", source_name="acme", updated_by="admin").to_dict()["source_name"] == "acme"
        finding = ExternalFinding(id="xf-1", tenant_id="t1", source="external:acme", external_id="e1", kind="other",
                                  severity_reported="critical", severity="warning", title="t", evidence={}).to_dict()
        assert (finding["severity_reported"], finding["severity"]) == ("critical", "warning")

    def test_the_cursor_and_token_tables(self):
        assert IdentityDetectionCursor.__table__.c.logs_cursor.nullable is False
        assert IdentityDetectionCursor.__table__.c.rescanned_at.nullable is True
        assert [c.name for c in IntegrationTokenUse.__table__.primary_key.columns] == ["tenant_id", "credential_id", "jti"]


def _method_fields_ok(method, key, previous, oidc, mtls) -> bool:
    """The method rule, case by case (each argument but the method: are its fields set?)."""
    if method == "secret":
        return key and not oidc and not mtls
    if method == "oidc":
        return oidc and not key and not previous and not mtls
    return mtls and not key and not previous and not oidc


@pytest.fixture(scope="module")
def engine():
    import subprocess
    import sys

    from sqlalchemy import create_engine, inspect, text

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("identity_detection"):
        env = {**os.environ, "DATABASE_URL": url}
        root = Path(__file__).resolve().parents[1]

        def alembic(*args):
            proc = subprocess.run([sys.executable, "-m", "alembic", *args], cwd=root, env=env,
                                  capture_output=True, text=True, timeout=600)
            assert proc.returncode == 0, proc.stderr[-4000:]

        alembic("upgrade", "head")
        alembic("downgrade", PREVIOUS)
        down = inspect(create_engine(url, future=True))
        left = {t: cols & {c["name"] for c in down.get_columns(t)} for t, cols in ADDED_COLUMNS.items()}
        tables_left = set(NEW_TABLES) & set(down.get_table_names())
        down.bind.dispose()
        alembic("upgrade", "head")
        engine = create_engine(url, future=True)
        with engine.begin() as c:
            c.execute(text(
                "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, "
                "is_default, is_trial, suspended, features, settings) VALUES ('t1','t1','T1',"
                "'a@t1.example',true,false,false,false,'{}','{}')"
            ))
            c.execute(text(
                "INSERT INTO integration_sources (tenant_id, source_name, updated_by) VALUES ('t1','acme','admin')"
            ))
            c.execute(text(
                "INSERT INTO idp_servers (id, tenant_id, name, issuer, type, supports_pkce, supports_refresh_tokens, "
                "supports_client_credentials, token_endpoint_auth_methods, scopes_supported, "
                "response_types_supported, grant_types_supported, discovery_cache_ttl, enabled, verified) "
                "VALUES ('idp-1','t1','idp','https://idp.example','manual',true,false,false,'[]','[]','[]','[]',"
                "3600,true,true)"
            ))
        engine.after_downgrade = {"columns": left, "tables": tables_left}
        yield engine
        engine.dispose()


def _refused(engine, sql: str, **params) -> bool:
    from sqlalchemy import text
    from sqlalchemy.exc import DataError, IntegrityError

    with engine.connect() as c:
        tx = c.begin()
        try:
            c.execute(text(sql), params)
        except (IntegrityError, DataError):
            tx.rollback()
            return True
        tx.rollback()
        return False


_PROXY = (
    "INSERT INTO proxy_logs (id, tenant_id, proxy_type, end_user_session_id, http_method, endpoint, success, "
    "source_network, network_class, erased_at) VALUES ('pl-x','t1','mcp','','POST','/x',true,:net,:cls,:erased)"
)

_CRED = (
    "INSERT INTO integration_credentials (id, tenant_id, name, source_name, auth_method, key_hash, key_prefix, "
    "previous_key_hash, previous_key_expires_at, oidc_idp_server_id, oidc_subject, oidc_audience, "
    "mtls_idp_server_id, mtls_spiffe_id, scope, created_by, created_at, rotated_at, expires_at, "
    "suspended_at, suspended_reason, revoked_at, revoked_by) VALUES ('int-x','t1','n',:source,:method,:key,:prefix,"
    ":prev,:prev_at,:oidc_idp,:oidc_sub,:oidc_aud,:mtls_idp,:mtls_id,'findings:write','admin',"
    "TIMESTAMPTZ '2026-11-01T00:00:00Z',:rotated,:expires,:susp_at,:susp,:rev_at,:rev_by)"
)


def _cred(**over):
    row = dict(source="acme", method="secret", key="a" * 64, prefix="brutor_int_abcdef", prev=None, prev_at=None,
               oidc_idp=None, oidc_sub=None, oidc_aud=None, mtls_idp=None, mtls_id=None, rotated=None,
               expires="2026-12-01T00:00:00Z", susp_at=None, susp=None, rev_at=None, rev_by=None)
    row.update(over)
    return row


def _fields(method, key, previous, oidc, mtls):
    return dict(
        method=method,
        key="a" * 64 if key else None, prefix="brutor_int_abcdef" if key else None,
        prev="b" * 64 if previous else None, prev_at="2026-11-05T00:00:00Z" if previous else None,
        oidc_idp="idp-1" if oidc else None, oidc_sub="partner" if oidc else None,
        oidc_aud="brutor-integrations:t1" if oidc else None,
        mtls_idp="idp-1" if mtls else None, mtls_id="spiffe://partner.example/finder" if mtls else None,
    )


@pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)
class TestOnPostgres:
    def test_the_downgrade_removed_everything(self, engine):
        assert engine.after_downgrade == {"columns": {t: set() for t in ADDED_COLUMNS}, "tables": set()}

    @pytest.mark.parametrize(
        ("net", "cls", "erased", "refused"),
        [
            (None, None, None, False),
            ("203.0.113.0/24", "other", None, False),
            ("10.1.2.0/24", "private", None, False),
            ("203.0.113.0/24", None, None, True),
            (None, "cloud", None, True),
            (None, "cloud", "2026-11-20T00:00:00Z", False),
            ("203.0.113.0/24", "public", None, True),
            ("203.0.113.0/24", "Other", None, True),
        ],
    )
    def test_the_network_class_and_pair(self, engine, net, cls, erased, refused):
        assert _refused(engine, _PROXY, net=net, cls=cls, erased=erased) is refused

    def test_the_below_policy_index_is_partial(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            d = c.execute(text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_proxy_logs_below_policy'")).scalar()
        assert '(tenant_id, "timestamp")' in d and "WHERE ((credential_policy_outcome)::text = 'below_policy'::text)" in d

    @pytest.mark.parametrize(
        ("source", "exempt", "refused"),
        [
            (None, False, False), ("external:acme", False, False), ("external:acme", True, False),
            (None, True, True), ("external:A", False, True), ("acme", False, True), ("external:-x", False, True),
            ("external:" + "a" * 33, False, True),
        ],
    )
    def test_an_inbox_item_source_and_exemption(self, engine, source, exempt, refused):
        sql = (
            "INSERT INTO assurance_inbox_items (id, tenant_id, category, severity, fingerprint, title, "
            "source, health_exempt) VALUES ('inbox-x','t1','external_finding','warning','f','t',:s,:e)"
        )
        assert _refused(engine, sql, s=source, e=exempt) is refused

    def test_a_new_source_takes_the_default_policy(self, engine):
        from sqlalchemy import text

        with engine.connect() as c:
            row = c.execute(text(
                "SELECT max_severity, affects_health, allowed_kinds, max_findings_per_hour_per_credential, "
                "max_findings_per_hour_per_system, burst_per_minute, max_open_items, suspend_on_abuse "
                "FROM integration_sources WHERE source_name = 'acme'"
            )).one()
        assert tuple(row) == ("warning", False, list(FINDING_KINDS), 300, 100, 60, 500, True)

    @pytest.mark.parametrize(
        ("column", "value", "refused"),
        [
            ("max_severity", "'critical'", False), ("max_severity", "'error'", True),
            ("allowed_kinds", "'[]'::jsonb", True), ("allowed_kinds", "'{}'::jsonb", True),
            ("allowed_kinds", "'[\"other\"]'::jsonb", False),
            ("max_findings_per_hour_per_credential", "0", True), ("max_findings_per_hour_per_credential", "10000", False),
            ("max_findings_per_hour_per_system", "10001", True), ("burst_per_minute", "600", False),
            ("burst_per_minute", "601", True), ("max_open_items", "5001", True), ("max_open_items", "1", False),
        ],
    )
    def test_the_source_policy_bounds(self, engine, column, value, refused):
        assert _refused(engine, f"UPDATE integration_sources SET {column} = {value} WHERE source_name = 'acme'") is refused

    @pytest.mark.parametrize(
        "name,refused",
        [("acme", True), ("partner-2", False), ("a", True), ("Acme", True), ("-acme", True), ("a" * 32, False), ("a" * 33, True)],
    )
    def test_a_source_name(self, engine, name, refused):
        # `acme` exists: a source is one per tenant and name.
        sql = "INSERT INTO integration_sources (tenant_id, source_name, updated_by) VALUES ('t1', :n, 'admin')"
        assert _refused(engine, sql, n=name) is refused

    @pytest.mark.parametrize(
        ("method", "key", "previous", "oidc", "mtls"),
        [(m, *flags) for m in INTEGRATION_AUTH_METHODS for flags in itertools.product((False, True), repeat=4)],
    )
    def test_the_method_fields_over_every_combination(self, engine, method, key, previous, oidc, mtls):
        refused = _refused(engine, _CRED, **_cred(**_fields(method, key, previous, oidc, mtls)))
        assert refused is not _method_fields_ok(method, key, previous, oidc, mtls)

    @pytest.mark.parametrize(
        ("method", "rotated", "expires", "refused"),
        [
            ("secret", None, "2027-01-30T00:00:00Z", False),  # 90 days
            ("secret", None, "2027-01-30T00:00:01Z", True),
            ("secret", "2026-11-20T00:00:00Z", "2027-02-18T00:00:00Z", False),  # 90 days after the rotation
            ("secret", None, "2026-11-01T00:00:00Z", True),  # not after creation
            ("oidc", None, "2027-11-01T00:00:00Z", False),  # 365 days
            ("oidc", None, "2027-11-01T00:00:01Z", True),
            ("mtls", None, "2027-11-01T00:00:00Z", False),
        ],
    )
    def test_the_expiry_ceiling(self, engine, method, rotated, expires, refused):
        fields = _fields(method, method == "secret", False, method == "oidc", method == "mtls")
        assert _refused(engine, _CRED, **_cred(**fields, rotated=rotated, expires=expires)) is refused

    @pytest.mark.parametrize(
        ("over", "refused"),
        [
            ({"prev": "b" * 64, "prev_at": None}, True),
            ({"prev": None, "prev_at": "2026-11-05T00:00:00Z"}, True),
            ({"susp_at": "2026-11-10T00:00:00Z", "susp": "rate_abuse"}, False),
            ({"susp_at": "2026-11-10T00:00:00Z", "susp": "administrator"}, False),
            ({"susp_at": "2026-11-10T00:00:00Z", "susp": "bored"}, True),
            ({"susp_at": None, "susp": "rate_abuse"}, True),
            ({"susp_at": "2026-11-10T00:00:00Z", "susp": None}, True),
            ({"rev_at": "2026-11-10T00:00:00Z", "rev_by": "admin"}, False),
            ({"rev_at": "2026-11-10T00:00:00Z", "rev_by": None}, True),
            ({"source": "nobody"}, True),
            ({"method": "token"}, True),
        ],
    )
    def test_overlap_suspension_revocation_and_source(self, engine, over, refused):
        assert _refused(engine, _CRED, **_cred(**over)) is refused

    def test_a_secret_hash_and_a_binding_are_unique(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_CRED), _cred())
            with pytest.raises(IntegrityError, match="uq_integration_credentials_key_hash"):
                with c.begin_nested():
                    c.execute(text(_CRED.replace("'int-x','t1','n'", "'int-y','t1','m'")), _cred())
            oidc = _cred(**_fields("oidc", False, False, True, False), expires="2027-01-01T00:00:00Z")
            c.execute(text(_CRED.replace("'int-x','t1','n'", "'int-o','t1','o'")), oidc)
            with pytest.raises(IntegrityError, match="uq_integration_credentials_oidc"):
                with c.begin_nested():
                    c.execute(text(_CRED.replace("'int-x','t1','n'", "'int-p','t1','p'")), oidc)
            tx.rollback()

    def test_a_partner_token_is_used_once_and_goes_with_its_credential(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        use = ("INSERT INTO integration_token_uses (tenant_id, credential_id, jti, expires_at) "
               "VALUES ('t1','int-x','jti-1', now())")
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(_CRED), _cred())
            c.execute(text(use))
            with pytest.raises(IntegrityError, match="pk_integration_token_uses"):
                with c.begin_nested():
                    c.execute(text(use))
            c.execute(text("DELETE FROM integration_credentials WHERE id = 'int-x'"))
            assert c.execute(text("SELECT count(*) FROM integration_token_uses")).scalar() == 0
            tx.rollback()

    @pytest.mark.parametrize(
        ("over", "refused"),
        [
            ({}, False),
            ({"severity": "'critical'"}, False),
            ({"severity": "'fatal'"}, True),
            ({"severity_reported": "'none'"}, True),
            ({"confidence": "1.001"}, True),
            ({"confidence": "-0.1"}, True),
            ({"confidence": "0.875"}, False),
            ({"source": "'acme'"}, True),
            ({"received_count": "0"}, True),
            ({"last_received_at": "TIMESTAMPTZ '2026-11-01T00:00:00Z'"}, True),
        ],
    )
    def test_an_external_finding(self, engine, over, refused):
        row = {"source": "'external:acme'", "severity_reported": "'critical'", "severity": "'warning'",
               "confidence": "NULL", "received_count": "1",
               "last_received_at": "TIMESTAMPTZ '2026-11-10T00:00:00Z'"}
        row.update(over)
        sql = (
            "INSERT INTO external_findings (id, tenant_id, source, external_id, kind, severity_reported, severity, "
            "confidence, title, evidence, received_count, first_received_at, last_received_at) VALUES "
            f"('xf-x','t1',{row['source']},'e-1','other',{row['severity_reported']},{row['severity']},"
            f"{row['confidence']},'t','{{}}',{row['received_count']},TIMESTAMPTZ '2026-11-05T00:00:00Z',"
            f"{row['last_received_at']})"
        )
        assert _refused(engine, sql) is refused

    def test_a_repost_is_the_same_finding(self, engine):
        from sqlalchemy import text
        from sqlalchemy.exc import IntegrityError

        sql = (
            "INSERT INTO external_findings (id, tenant_id, source, external_id, kind, severity_reported, severity, "
            "title, evidence, first_received_at, last_received_at) VALUES (:id,'t1','external:acme','e-1','other',"
            "'info','info','t','{}', now(), now())"
        )
        with engine.connect() as c:
            tx = c.begin()
            c.execute(text(sql), {"id": "xf-1"})
            with pytest.raises(IntegrityError, match="uq_external_findings_id"):
                c.execute(text(sql), {"id": "xf-2"})
            tx.rollback()

    @pytest.mark.parametrize(
        ("preset", "allowlist", "key", "refused"),
        [
            (None, None, None, False),
            (None, "'[\"id\"]'", None, False),
            ("'abuse_detection'", None, "'gAAAA'", False),
            ("'abuse_detection'", "'null'", None, False),
            ("'abuse_detection'", "'[\"id\"]'", None, True),
            ("'other'", None, None, True),
            (None, None, "'gAAAA'", True),
        ],
    )
    def test_the_export_preset(self, engine, preset, allowlist, key, refused):
        sql = (
            "INSERT INTO audit_export_destinations (id, tenant_id, name, destination_type, enabled, config, "
            f"interval_seconds, preset, field_allowlist, address_hmac_key_encrypted) VALUES "
            f"('d-x','t1','n','webhook',true,'{{}}',3600,"
            f"{preset or 'NULL'},{allowlist or 'NULL'},{key or 'NULL'})"
        )
        assert _refused(engine, sql) is refused
