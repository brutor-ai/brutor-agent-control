# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Two tenants with one object of every kind each, for the isolation sweep
(`tests/test_route_tenant_isolation_sweep.py`).

**One factory for every kind.** `row_of(table, person)` makes a valid row of
any table of the schema from its columns, so a new table has its objects in
both tenants the day it is added. A table whose columns the factory cannot
guess (a CHECK constraint over several columns, a value the product parses)
gets one entry in `ROW_VALUES`; the Enterprise Edition's tables have theirs
in the same place, since the schema is one.

**One identifier for every object of a tenant.** Every object of tenant B, of
whatever kind, has the id, the name and the natural key `B.key` (`B.number`
where the key is an integer), and refers to B's other objects by it. So
`B.key` put anywhere in a request names a real object of B, whatever kind the
route looks for, and the sweep needs no table of which parameter names which
kind. `NOBODY` is the identifier of nothing, in the same form.

**Marked values.** Every other text of a tenant's objects is a mark of its
own (`mark(...)`), so that a value of B in an answer to A is found wherever
it appears, and says which column it came from.
"""

from __future__ import annotations

import enum
import hashlib
import re
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, List

import sqlalchemy as sa

import tests.conftest  # noqa: F401  (the SQLite shims)
import app.database.models  # noqa: F401  (registers every model)
from app.database import Base



def in_time(**ahead: float) -> datetime:
    """The moment so far from now, read when a row or a request is made and
    never when this module is imported (`test_no_import_time_clock.py`)."""
    return datetime.now(timezone.utc).replace(microsecond=0) + timedelta(**ahead)


def _in_time(**ahead: float) -> Callable[[Any], datetime]:
    """The same as a value of the tables below, which take a function of the person."""
    return lambda _person: in_time(**ahead)


@dataclass(frozen=True)
class Person:
    """Who the objects of a tenant belong to, and what they are called."""

    tenant: str
    key: str
    number: int
    letter: str

    @property
    def digest(self) -> str:
        """64 lower-case hexadecimal digits, for a hash column."""
        return ("a1" if self.letter == "a" else "b2") * 32


B = Person("t2", "bvictim-id0", 90002, "b")
A = Person("t1", "aowners-id0", 90001, "a")
NOBODY = Person("t9", "nobodys-id0", 90009, "n")
# What belongs to no tenant (a catalogue, a framework): one object, both see it.
SHARED = Person("", "shareds-id0", 90003, "s")

def secret_of(person: Person, kind: str) -> str:
    """The credential of an object of `person` that has one of its own (a
    partner's integration credential, a registered client): its hash is in
    the object's row."""
    return {"integration": "brutor_int_", "registration": "sweep-registration-"}[kind] + person.key


def _hash_of(kind: str) -> Callable[[Person], str]:
    return lambda person: hashlib.sha256(secret_of(person, kind).encode()).hexdigest()


_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
_COLUMNS: Dict[str, str] = {}


def _name_of(column: str) -> str:
    """Five characters that stand for a column, the same in every run (the
    gateway's sweep reads a copy of this world)."""
    number, out = int(hashlib.sha256(column.encode()).hexdigest(), 16), ""
    for _ in range(5):
        number, rest = divmod(number, 36)
        out += _ALPHABET[rest]
    known = _COLUMNS.setdefault(out, column)
    assert known == column, f"{known} and {column} have the same mark"
    return out


def mark(person: Person, table: str, column: str) -> str:
    """The marked value of one column of one tenant's objects: `zq`, the
    tenant's letter, the column's five characters, `q`."""
    return f"zq{person.letter}{_name_of(f'{table}.{column}')}q"


def marks_in(text: str, person: Person) -> List[str]:
    """The columns of `person`'s objects whose values are in `text`."""
    found = set(re.findall(rf"zq{person.letter}([0-9a-z]{{4,5}})", text.lower()))
    # A short column holds the beginning of its mark.
    return sorted({column for m in found for name, column in _COLUMNS.items() if name.startswith(m)})


# ---------------------------------------------------------------------------
# The factory
# ---------------------------------------------------------------------------

Value = Any
_KEYLIKE = re.compile(r"(^|_)(id|ids|uuid|key|kid|slug|ref|name|subject|username|handle|stack|issuer|jti)$")
# A column whose text is one of a few words, without a type that says so. The
# column's own default, or nothing; a table that needs one names it.
_WORDLIKE = re.compile(
    r"(^|_)(status|state|kind|type|mode|method|action|level|tier|severity|basis|stage|class|scope|role|source|"
    r"algorithm|alg|protocol|channel|reason_code|outcome|verdict|currency|region|cadence|classification|policy|"
    r"version|format|language|cron|schedule|period|window|category|origin|risk|provider|runtime|plan|by|via|event)$"
)
_SEALED = re.compile(r"(encrypted|ciphertext|sealed|_hash|sha256|digest|signature|public_key|_pem|totp)")


def _in_words(table: sa.Table) -> Dict[str, str]:
    """The first word a CHECK constraint `column IN ('a', 'b')` allows."""
    out: Dict[str, str] = {}
    for constraint in table.constraints:
        if isinstance(constraint, sa.CheckConstraint) and constraint.sqltext is not None:
            for column, first in re.findall(r"(\w+) IN \('([^']*)'", str(constraint.sqltext)):
                out.setdefault(column, first)
    return out


def _tenant_of_table(table: sa.Table, seen: tuple = ()) -> bool:
    """Whether the table's rows belong to a tenant: by its own column, or
    through a parent."""
    if "tenant_id" in table.c or table.name == "tenants":
        return True
    return any(
        fk.column.table.name not in seen and _tenant_of_table(fk.column.table, (*seen, table.name))
        for fk in table.foreign_keys
    )


def tenant_tables() -> List[sa.Table]:
    return [t for t in Base.metadata.sorted_tables if _tenant_of_table(t)]


def _length(column: sa.Column) -> int:
    return getattr(column.type, "length", None) or 10_000


def _value(table: sa.Table, column: sa.Column, person: Person, words: Dict[str, str]) -> tuple:
    """(whether the column is written, its value)."""
    name, kind = column.name, column.type
    has_default = column.default is not None or column.server_default is not None
    required = not column.nullable or column.primary_key
    if name == "tenant_id":
        return True, person.tenant or None
    if column.foreign_keys:
        referred = next(iter(column.foreign_keys)).column
        target = referred.table
        if target.name == "tenants":
            return True, person.tenant
        if target is table and column.nullable:
            return True, None  # no parent of its own kind: a tree of one
        if not referred.primary_key:
            return True, row_of(target, person).get(referred.name)
        owner = person if _tenant_of_table(target) else SHARED
        return True, owner.number if isinstance(kind, sa.Integer) else owner.key
    if isinstance(kind, sa.Enum):
        return (False, None) if has_default or not required else (True, kind.enums[0])
    if isinstance(kind, sa.Uuid):
        text = str(uuid.uuid5(uuid.NAMESPACE_OID, person.key))
        return required or not has_default, uuid.UUID(text) if kind.as_uuid else text
    if type(kind).__name__ == "INET":
        return True, {"a": "10.1.0.1", "b": "10.2.0.2"}.get(person.letter, "10.9.0.9")
    if isinstance(kind, sa.types.TypeDecorator) and not required:
        return False, None
    if isinstance(kind, (sa.Integer,)):
        if column.primary_key or re.search(r"(^|_)user_ids?$", name):
            return True, person.number
        return (False, None) if has_default or not required else (True, 1)
    try:
        python = kind.python_type
    except NotImplementedError:
        python = str
    if python is str:
        if name in words:
            return (False, None) if has_default or not required else (True, words[name])
        if column.primary_key or (_KEYLIKE.search(name) and not has_default and not _SEALED.search(name)):
            return True, person.key[: _length(column)]
        if has_default or (not required and (_WORDLIKE.search(name) or _SEALED.search(name))):
            return False, None
        if _SEALED.search(name):
            return True, person.digest[: _length(column)]
        text = mark(person, table.name, name)
        if re.search(r"(url|uri|endpoint)$", name):
            text = f"https://{text}.example/{text}"
        elif "email" in name:
            text = f"{text}@{person.tenant or 'shared'}.example"
        return (True, text) if len(text) <= _length(column) else (required, text[: _length(column)])
    if has_default or not required:
        return False, None
    if python is datetime:
        later = re.search(r"(expires|until|window_end|valid_to|due)", name)
        return True, in_time(days=2) if later else in_time(hours=-1)
    return True, {
        bool: False, float: 1.0, Decimal: Decimal("1"), date: in_time().date(), dict: {}, list: [], bytes: b"x" * 32,
        uuid.UUID: uuid.uuid5(uuid.NAMESPACE_OID, person.key),
    }.get(python, person.key)


def _admission_policy() -> dict:
    from app.services.agent_skill_admission.policy import DEFAULT_POLICY

    return DEFAULT_POLICY.stored()


# What the factory cannot guess, by table: column -> value, or a function of
# the person. One entry per table, for the columns that need it.
def _marked(table: str, column: str, form: str = "{}") -> Callable[[Person], str]:
    return lambda person: form.format(mark(person, table, column))


_NO = sa.null()
_PEM = "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----"
_EC_KEY = {
    "algorithm": "ES256", "status": "active", "private_key_encrypted": "sealed", "activate_at": _NO,
    "retire_after": _NO, "retired_at": _NO,
}
_REVISED = {"created_at": _in_time(hours=-1)}
ROW_VALUES: Dict[str, Dict[str, Value]] = {
    "ai_system_record_access": {"record_ref": _NO, "record_ref_kid": _NO, "record_refs": _NO, "mode": "audit",
                                "verdict": "in_scope"},
    "evidence_signing_keys": {"custody": "sealed", "encrypted_seed": "sealed", "key_ref": _NO, "backend": _NO,
                              "status": "active"},
    "run_event_facts": {"inputs_hmac_kid": _NO, "facts_hmac_kid": _NO, "action": "mcp:server/tool", "final_reason": _NO},
    "run_policy_decisions": {"reason": _NO},
    "a2a_card_signing_keys": {**_EC_KEY, "public_jwk": {"kty": "EC", "crv": "P-256", "x": "A" * 43, "y": "A" * 43}},
    "cost_rollup_daily": {"list_unit_price": _NO, "fx_rate": _NO, "list_currency": _NO, "cost_kind": "model",
                          "unpriced_calls": 0, "failed_calls": 0, "cost_usd": Decimal("1")},
    "cost_rollup_pruned_daily": {"list_unit_price": _NO, "fx_rate": _NO, "list_currency": _NO, "cost_kind": "model",
                                 "unpriced_calls": 0, "failed_calls": 0, "cost_usd": Decimal("1")},
    "cost_rollup_days": {"source_max_created_at": _in_time(hours=-1), "pruned_before": _NO, "pruned_rows": 0},
    "currency_rates": {"currency": lambda p: {"a": "EUR", "b": "GBP"}[p.letter], "usd_per_unit": Decimal("1.5")},
    "hook_run_coverage": {"algorithm": "coverage/1", "mode": "observe"},
    "idp_servers": {"aws_server_id": _NO, "workload_kind": "spiffe", "protocol": "oidc", "type": "generic",
                    "spiffe_trust_domain": _marked("idp_servers", "spiffe_trust_domain", "{}.example"), "jwks_uri": _NO,
                    "issuer": _marked("idp_servers", "issuer", "https://{}.example"),
                    "trust_bundle_distrusted_by": _NO, "trust_bundle_distrust_reason": _NO,
                    "dcr_mode": "open", "workload_audiences": ["brutor"]},
    "kb_embedding_spaces": {"qdrant_collection": lambda p: f"brutor_kb_{p.tenant}_g1"},
    "portal_email_outbox": {"token_expires_at": _in_time(days=1)},
    "proxy_logs": {"tool_cost_usd": _NO, "tool_list_price": _NO, "tool_fx_rate": _NO, "network_class": "private",
                   "source_network": "10.0.0.0/24", "proxy_type": "llm", "source": "gateway", "http_method": "POST",
                   "chain_version": "v6", "credential_kind": "api_key", "success": True, "timestamp": _in_time(),
                   "created_at": _in_time(), "client_ip": "10.0.0.1", "llm_total_tokens": 100},
    "run_interventions": {"action": "abort", "hold_principal": True},
    "skill_sources": {"credential_ref": _NO},
    "acs_policy_attachments": {"manifest_sha256": lambda p: p.digest, "bound_points": [], "engine_version": "1"},
    "agent_skills": {"source_repository": None, "revoked_by": _NO, "revocation_reason": _NO, "deprecation_reason": _NO, "gateway_config": {}, "egress_allowlist": [],
                     "content_authors": []},
    "ai_system_gate_exceptions": {"requirement": "workload_identity_enforced", "granted_level": "bound_key",
                                  "granted_at": _in_time(hours=-1), "revoked_by": _NO,
                                  "justification": _marked("ai_system_gate_exceptions", "justification",
                                                           "a justification long enough {}")},
    "ai_system_lifecycle_events": {"to_stage": "active"},
    "idp_trust_bundle_sources": {"kind": "https_web", "endpoint_spiffe_id": _NO, "bootstrap_pem": _NO, "pem": _NO},
    "integration_credentials": {
        "auth_method": "secret", "scope": "findings:write", "key_hash": _hash_of("integration"), "key_prefix": lambda p: p.key,
        "oidc_idp_server_id": _NO, "oidc_subject": _NO, "oidc_audience": _NO, "mtls_idp_server_id": _NO,
        "mtls_spiffe_id": _NO, "suspended_reason": _NO, "revoked_by": _NO, "previous_key_hash": _NO, **_REVISED,
    },
    "resource_group_llm_models": {"bound_via_routing_group_id": _NO},
    "run_fact_extractors": {"action": "mcp:server/tool", "facts": [{"name": "amount", "path": "/amount", "type": "number"}]},
    "agent_skill_scan_requests": {"deadline_at": _in_time(days=1), "lease_owner": _NO, "error_code": _NO},
    "ai_system_incident_windows": {"ends_at": _in_time(hours=1), "resource_type": _NO, "resource_id": _NO},
    "ai_system_replay_runs": {"preview_id": _NO, "preview_side": _NO},
    "end_user_idp_links": {"linked_by": "administrator"},
    "end_user_mfa_resets": {"reason": _marked("end_user_mfa_resets", "reason", "lost the phone {}")},
    "external_findings": {"source": lambda p: f"external:{p.key}"},
    "kb_oauth_states": {"end_user_id": _NO, "admin_type": "tenant"},
    "mcp_servers": {"service_oauth_client_id": _NO, "health_status": "healthy"},
    "resource_group_agent_skills": {"version_pinned": True},
    "agent_certificate_denials": {"x5t_s256": lambda p: p.letter * 43, "spiffe_id": _NO},
    "agent_skill_scan_evidence": {"scanner_version": "1", "rules_digest": lambda p: p.digest, "error_code": _NO,
                                  "trigger": "manual", "policy_fingerprint": _NO},
    "ai_system_dependencies": {"depends_on_system_id": _NO, "role": "external", "contract_pin": _NO},
    "ai_system_runs": {"outcome_conformance": "declared", "terminal_state": "completed"},
    "ai_system_run_segments": {"outcome_conformance": "declared"},
    "ai_system_response_policies": {"actions": []},
    "agent_skill_admission_exceptions": {"kind": "findings"},
    "agent_skill_admission_policies": {"policy": lambda _p: _admission_policy()},
    "agent_skill_blocks": {"kind": "repository", "lift_reason": None,
                           "value": lambda p: f"github.com/{mark(p, 'agent_skill_blocks', 'value')}/skills"},
    "run_policies": {"kind": "requires", "definition": lambda p: {
        "id": p.key, "kind": "requires", "effect": "deny", "mode": "audit", "enabled": True,
        "applies_to": {"action": "mcp:server/refund"}, "event": {"action": "mcp:server/verify", "phase": "response"},
    }},
    "data_erasure_events": {"subject_kinds": []},
    "usage_import_connectors": {"import_api": "openai_usage_costs"},
    "llm_runner_machines": {"status": "online", "adapter_type": "llmd", "kube_namespace": lambda p: p.key},
    "saved_log_views": {"is_shared": True},
    "ai_system_data_scopes": {"keys": [{"key": "customer", "source": "declared"}]},
    "kubernetes_deployments": {"namespace": lambda p: p.key},
    "llm_routing_group_tier": {"tier": "simple"},
    "admin_mfa_resets": {"principal": "tenant"},
    "cloud_jobs": {"kind": "recovery", "status": "waiting_for_approval"},
    "admin_invitations": {"kind": "recovery", "job_id": lambda p: p.key, "account_id": None, "sealed_name": None, "notices": []},
    # Over: nobody of the operator's staff may see either tenant.
    "support_grants": {"mode": "read", "area": "all", "starts_at": _in_time(days=-2), "ends_at": _in_time(days=-1),
                       "ended_at": _in_time(days=-1), "ended_by": "time", "notices": []},
    "cloud_tenants": {"document": {"state": "active"}},
    # Asked for, and not made yet.
    "whole_exports": {"ended_by": _NO, "sealed_key": _NO, "archive_sha256": _NO, "ready_at": _NO, "try_at": _NO},
    "oauth_app_clients": {"auto_registered": True, "registration_access_token_sha256": _hash_of("registration")},
    "policy_bundles": {"latest_version": 1, "active_version": 1},
    "agent_identities": {"idp_subject": _marked("idp_servers", "spiffe_trust_domain", "spiffe://{}.example/agent")},
    "tenant_role_permissions": {"permission": "resourcegroup:read"},
    "agent_grants": {"effect": "allow"},
    "policy_templates": {"is_system": False, "documents": []},
    "resource_groups": {"group_type": "AI_SYSTEM", "lifecycle_stage": "active", "is_active": True},
}


def _picture(table: str, person: Person) -> Dict[str, Value]:
    """An uploaded photo or icon: bytes that say whose they are."""
    data = mark(person, table, "picture").encode()
    return {"data": data, "mime_type": "image/png", "size": len(data), "hash": person.digest, "uploaded_at": in_time()}


def row_of(table: sa.Table, person: Person, **values: Value) -> Dict[str, Value]:
    """A row of `table` that belongs to `person`."""
    words = _in_words(table)
    row: Dict[str, Value] = {}
    for column in table.columns:
        written, value = _value(table, column, person, words)
        if written:
            row[column.name] = value
    for prefix in ("photo", "icon"):
        if f"{prefix}_data" in table.c:
            row.update({f"{prefix}_{k}": v for k, v in _picture(table.name, person).items() if f"{prefix}_{k}" in table.c})
    for name, value in {**ROW_VALUES.get(table.name, {}), **values}.items():
        row[name] = value(person) if callable(value) else value
    return row


# ---------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------

# The installation's own tables: one row, made by the start, or the platform's.
_OF_THE_INSTALLATION = {
    "edition_marker", "issuer_signing_keys", "keyring_versions", "keyring_reencryption_status", "schema_version",
    "outbound_allowed_addresses",
    "system_admins", "system_admin_sessions", "system_admin_audit_logs", "tenants",
}


#: Of a tenant, though no column says so: a row of another table of the tenant's
#: names it.
_NAMED_BY_A_TENANTS_ROW = {"cloud_jobs"}


def _owners(table) -> tuple:
    return (A, B) if _tenant_of_table(table) or table.name in _NAMED_BY_A_TENANTS_ROW else (SHARED,)


def keys_off(session) -> None:
    """To the end of the transaction Postgres takes a row that points across
    two tenants, as it did before `app/database/tenant_links.py`: for a test of
    what the product makes of one that is there all the same. SQLite asks nothing."""
    if session.get_bind().dialect.name == "postgresql":
        session.execute(sa.text("SET LOCAL session_replication_role = replica"))


def fill(session) -> None:
    """One object of every kind for A and for B, and one of every kind that
    belongs to nobody."""
    if session.get_bind().dialect.name == "postgresql":
        # The objects refer to one another in circles; every reference is to
        # an object made here (`test_every_reference_of_the_world_holds`).
        session.execute(sa.text("SET LOCAL session_replication_role = replica"))
    else:
        # It holds to the end of a transaction, and the driver opens one only at
        # the first write: without BEGIN the next read already ends it.
        if not session.connection().connection.driver_connection.in_transaction:
            session.execute(sa.text("BEGIN"))
        session.execute(sa.text("PRAGMA defer_foreign_keys = ON"))
    database = sa.inspect(session.connection())
    there = set(database.get_table_names())
    for table in Base.metadata.sorted_tables:
        # A table of a later revision is not there while an earlier one is tested, nor is a later column.
        if table.name in _OF_THE_INSTALLATION or table.name not in there:
            continue
        columns = {column["name"] for column in database.get_columns(table.name)}
        for person in _owners(table):
            row = row_of(table, person)
            session.execute(table.insert().values(**{name: value for name, value in row.items() if name in columns}))
    tenants = Base.metadata.tables["tenants"]
    for person in (A, B):
        session.execute(tenants.update().where(tenants.c.id == person.tenant).values(
            display_name=mark(person, "tenants", "display_name"),
            organization_name=mark(person, "tenants", "organization_name"),
            primary_contact_email=f"{mark(person, 'tenants', 'primary_contact_email')}@{person.tenant}.example",
            primary_contact_name=mark(person, "tenants", "primary_contact_name"),
            billing_email=f"{mark(person, 'tenants', 'billing_email')}@{person.tenant}.example",
        ))
    # A person's own saved view is changed by that person: the administrators
    # the sweep signs in as own theirs.
    admins, views = Base.metadata.tables["tenant_admins"], Base.metadata.tables["saved_log_views"]
    for person in (A, B):
        session.execute(views.update().where(views.c.tenant_id == person.tenant).values(
            owner_admin_id=sa.select(admins.c.id).where(admins.c.username == f"admin_{person.tenant}").scalar_subquery()
        ))
    if session.get_bind().dialect.name == "sqlite":
        broken = sorted({tuple(row)[::2] for row in session.execute(sa.text("PRAGMA foreign_key_check"))})
        assert not broken, f"references to objects the world does not hold (table, referred table): {broken}"


# ---------------------------------------------------------------------------
# The same world for the gateway
# ---------------------------------------------------------------------------

# Where the gateway keeps it, in its own directory (`tests/siblings.py`).
GATEWAY_COPY = "tests/fixtures/two_tenant_world.sql"


def as_sql() -> str:
    """The rows of `fill` as SQL for Postgres, every time relative to the
    moment it is run: the world of the gateway's sweep
    (its `tests/integration/second_tenant_sweep.rs`), which so has an
    object of every kind from the same factory."""
    lines = [
        "-- One object of every kind for tenant t1 (A) and tenant t2 (B).",
        "-- Generated from control-plane/tests/two_tenant_world.py:",
        "--   BRUTOR_WRITE_GATEWAY_WORLD=1 pytest tests/test_two_tenant_world.py",
        "SET LOCAL session_replication_role = replica;",
    ]
    for table in Base.metadata.sorted_tables:
        if table.name in _OF_THE_INSTALLATION:
            continue
        for person in _owners(table):
            row = row_of(table, person)
            for column in table.columns:  # what the model's own default fills in
                if column.name not in row and column.default is not None:
                    default = column.default.arg
                    row[column.name] = default(None) if callable(default) else default
            columns = ", ".join(f'"{name}"' for name in row)
            values = ", ".join(_literal(table.c[name], value) for name, value in row.items())
            lines.append(f'INSERT INTO "{table.name}" ({columns}) VALUES ({values});')
    return "\n".join(lines) + "\n"


def _literal(column: sa.Column, value: Any) -> str:
    from app.database.stored_json import dumps

    if value is None or isinstance(value, sa.sql.elements.Null):
        return "NULL"
    if isinstance(value, sa.sql.elements.ClauseElement):  # `func.now()` as a default
        return "now()"
    if isinstance(value, enum.Enum):
        value = value.name if isinstance(column.type, sa.Enum) else value.value
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float, Decimal)) and not isinstance(column.type, sa.JSON):
        return str(value)
    if isinstance(value, bytes):
        return f"'\\x{value.hex()}'::bytea"
    if isinstance(value, datetime):
        value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return f"now() + interval '{round((value - in_time()).total_seconds() / 3600)} hours'"
    if isinstance(value, date):
        return "current_date"
    if isinstance(column.type, sa.ARRAY):
        assert value == [], f"{column}: an array with members needs a literal of its own"
        return "'{}'"
    if isinstance(column.type, sa.JSON) or isinstance(value, (dict, list)):
        value = dumps(value)
    text = str(value).replace("'", "''")
    return f"'{text}'"
