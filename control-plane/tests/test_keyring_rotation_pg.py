# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation keyring on a real Postgres: the key table and its
revision, the control plane's keyring read from it, a whole rotation (stage,
activate, re-encrypt every sealed column, retire), and the faults on the way:
a rotation interrupted part-way, a wrong key, a retired key, concurrent
writers and passes, one leader.

Every test starts from an empty key table (the bootstrap version) and a
runtime that reads this database's table.
"""

from __future__ import annotations

import json
import os
import threading
from typing import Dict, List

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from app.services.keyring import envelope, reencrypt, runtime as keyring_runtime, service
from app.services.keyring.columns import SEALED_COLUMNS, SealedColumn, Shape, by_name
from app.services.keyring.context import Row
from app.services.keyring.errors import Invalid, NotLoaded, Refused, RetiredKid, UnknownKid
from app.services.keyring.purpose import Purpose
from app.services.keyring.store import read_rows
from app.services.oauth.encryption_service import EncryptionService, key_id

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

# The suite's ENCRYPTION_KEY: what the install sealed (the seed) is under the same keyring.
MASTER = os.environ["ENCRYPTION_KEY"]
#: How long a version decrypts only before it may be retired (an approval binding's 7 d, 1 h and 60 s).
WAIT = __import__("app.services.keyring.rotation", fromlist=["x"]).retirement_wait_secs()


class _Config:
    def __init__(self, key: str = MASTER):
        self.key = key

    def get_encryption_key(self) -> str:
        return self.key


def _svc(key: str = MASTER) -> EncryptionService:
    return EncryptionService(config_manager=_Config(key))  # type: ignore[arg-type]


#: A row for values the tests keep outside the sealed columns.
X = Row("k3_values", "secret", "x", None)
GR = Row("guardrail_configs", "providers", "k3-gr", "default")
PB = Row("policy_bundles", "yaml_content", "k3-pb", "default")


def MCP(ident: str) -> Row:
    return Row("mcp_servers", "auth_token", ident, "default")


@pytest.fixture(scope="module")
def engine():
    from tests.admin_endpoint_harness import throwaway_installed_pg_database

    gen = throwaway_installed_pg_database("fx_k3_keyring")
    url = next(gen)
    eng = create_engine(url, future=True)
    try:
        yield eng
    finally:
        eng.dispose()
        gen.close()


def _reader(engine):
    def read():
        with engine.connect() as c:
            return read_rows(c)
    return read


@pytest.fixture
def fresh(engine):
    """An empty key table and the test tables, and a runtime on this table."""
    with engine.begin() as c:
        c.execute(text("DELETE FROM keyring_versions"))
        c.execute(text("DELETE FROM keyring_reencryption_status"))
        c.execute(text("DELETE FROM mcp_servers WHERE id LIKE 'k3-%'"))
        c.execute(text("DELETE FROM guardrail_configs WHERE id LIKE 'k3-%'"))
        c.execute(text("DELETE FROM policy_bundles WHERE id LIKE 'k3-%'"))
        c.execute(text("DELETE FROM brutor_token_keys"))
    previous = keyring_runtime.runtime()
    keyring_runtime.configure(reader=_reader(engine), reload_every=30, source="tests: keyring_versions")
    try:
        yield engine
    finally:
        keyring_runtime._runtime = previous


_DUMMY = {
    "character varying": "'x'", "text": "'x'", "integer": "0", "bigint": "0", "smallint": "0",
    "boolean": "false", "json": "'{}'::json", "jsonb": "'{}'::jsonb", "double precision": "0",
    "numeric": "0", "timestamp with time zone": "now()", "timestamp without time zone": "now()",
}


def _insert(engine, table: str, values: Dict[str, str], params: Dict[str, object]) -> None:
    with engine.begin() as c:
        rows = c.execute(text(
            "SELECT column_name, data_type, udt_name FROM information_schema.columns WHERE table_schema = 'public' "
            "AND table_name = :t AND is_nullable = 'NO' AND column_default IS NULL"), {"t": table}).all()
        values = dict(values)
        values.setdefault("tenant_id", "'default'")
        for column, kind, udt in rows:
            # An enum: its first value.
            values.setdefault(column, f"(enum_range(NULL::{udt}))[1]" if kind == "USER-DEFINED" else _DUMMY[kind])
        c.execute(text(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join(values.values())})"), params)


def _value(engine, table: str, column: str, key: str, ident: str) -> str:
    with engine.connect() as c:
        return c.execute(text(f"SELECT {column}::text FROM {table} WHERE {key} = :id"), {"id": ident}).scalar()


def _seed(engine, svc: EncryptionService, n: int = 12) -> Dict[str, str]:
    """Sealed values in a column of each shape; returns the plaintexts by id."""
    plain = {}
    for i in range(n):
        ident = f"k3-mcp-{i:02d}"
        plain[ident] = f"mcp-token-{i}"
        _insert(engine, "mcp_servers", {"id": ":id", "name": ":id", "auth_token": ":v"},
                {"id": ident, "v": svc.seal_row(MCP(ident), plain[ident])})
    providers = [{"provider": "bedrock", "api_key": svc.seal_row(GR.at("/0/api_key"), "gr-key"),
                  "config": {"aws_secret_access_key": svc.seal_row(GR.at("/0/config/aws_secret_access_key"), "gr-aws"),
                             "region": "eu-west-1"}}]
    _insert(engine, "guardrail_configs", {"id": "'k3-gr'", "name": "'k3-gr'", "providers": "CAST(:p AS json)"},
            {"p": json.dumps(providers)})
    yaml = (f"spec:\n  providers:\n    - api_key: \"{svc.seal_row(PB.at('/spec/providers/0/api_key'), 'yaml-key')}\""
            "  # the key\n      region: eu\n")
    _insert(engine, "policy_bundles", {"id": "'k3-pb'", "name": "'k3-pb'", "yaml_content": ":y",
                                       "scope_group_id": "(SELECT id FROM resource_groups WHERE tenant_id = 'default' LIMIT 1)"}, {"y": yaml})
    return plain


def _token_key(engine, svc: EncryptionService) -> str:
    from sqlalchemy.orm import Session

    from app.services import brutor_token_keys

    with Session(bind=engine) as db:
        brutor_token_keys.ensure_active_keys(db)
        row = db.query(brutor_token_keys.BrutorTokenKey).first()
        return row.id


def _age(engine, kid: str, column: str, seconds: int) -> None:
    """Move a version's time back by `seconds` (as if that time had passed)."""
    with engine.begin() as c:
        c.execute(text(f"UPDATE keyring_versions SET {column} = {column} - :s WHERE kid = :k"),
                  {"s": seconds, "k": kid})
    keyring_runtime.runtime().refresh()


def _pass(engine, svc, columns=None):
    results = reencrypt.run_locked(engine, svc, columns or SEALED_COLUMNS)
    assert results is not None, "the lock is free"
    for column, report, error in results:
        assert error is None, (column.name, error)
    return {c.name: r for c, r, _ in results}


def _rotate_to_active(engine, svc) -> str:
    change = service.stage(engine, svc.master, "tester", service.DEFAULT_ACTIVATION_DELAY_SECS)
    _pass_time(engine, service.DEFAULT_ACTIVATION_DELAY_SECS + 1)
    service.activate(engine, "tester")
    return change.kid


def _pass_time(engine, seconds: int) -> None:
    """Move every version's creation and activation time back by `seconds`
    (as if that time had passed): the next stage is after every version, as
    it is on a real clock."""
    with engine.begin() as c:
        c.execute(text("UPDATE keyring_versions SET created_at = created_at - :s, activate_at = activate_at - :s"
                       " WHERE origin <> 'bootstrap'"), {"s": seconds})
    keyring_runtime.runtime().refresh()


# --- the revision ------------------------------------------------------------------------------


@pytest.mark.parametrize("values,refused", [
    ({"kid": "'KR-UPPER'"}, "ck_keyring_versions_kid"),
    ({"state": "'gone'"}, "ck_keyring_versions_state"),
    ({"origin": "'bootstrap'"}, "ck_keyring_versions_root"),
    ({"salt": "'\\x00'::bytea"}, "ck_keyring_versions_lengths"),
    ({"state": "'staged'"}, "ck_keyring_versions_activate_at"),
    ({"state": "'retired'", "deactivated_at": "1"}, "ck_keyring_versions_retired_at"),
    ({"state": "'decrypt_only'"}, "ck_keyring_versions_deactivated_at"),
])
def test_every_check_of_the_key_table_refuses(fresh, values, refused):
    row = {"kid": "'kr-0123456789ab'", "state": "'active'", "origin": "'wrapped'", "backend": "'local'",
           "key_ref": "'local:x'", "wrapped_root": "'\\x01'::bytea", "salt": "decode(repeat('00', 32), 'hex')",
           "check_value": "decode(repeat('00', 16), 'hex')", "created_at": "1"}
    with pytest.raises(IntegrityError) as raised:
        with fresh.begin() as c:
            row.update(values)
            c.execute(text(f"INSERT INTO keyring_versions ({', '.join(row)}) VALUES ({', '.join(row.values())})"))
    assert refused in str(raised.value)


def test_one_active_one_staged_one_bootstrap_version(fresh):
    svc = _svc()
    service.stage(fresh, svc.master, "tester")
    with pytest.raises(IntegrityError, match="uq_keyring_versions_one_active"):
        with fresh.begin() as c:
            c.execute(text("UPDATE keyring_versions SET state = 'active', activate_at = NULL WHERE state = 'staged'"))


# --- the runtime reads the table ----------------------------------------------------------------


def test_an_empty_table_is_the_bootstrap_version_and_a_staged_one_is_read_at_once(fresh):
    svc = _svc()
    sealed = svc.seal_row(X, "before")
    assert key_id(sealed).startswith("boot-")
    change = service.stage(fresh, svc.master, "tester")
    rows = read_rows(fresh.connect())
    assert [(r.origin, r.state) for r in rows] == [("bootstrap", "active"), ("wrapped", "staged")]
    # Staged: decrypts at once, seals nothing yet.
    assert key_id(svc.seal_row(X, "still bootstrap")).startswith("boot-")
    ring = keyring_runtime.runtime().keyring(svc.master, sealing=False)
    early = envelope.seal(ring, Purpose.AT_REST, X.context(), b"sealed elsewhere", 1 << 40)
    assert key_id(early) == change.kid
    assert svc.open_row(X, early) == "sealed elsewhere"


def test_a_staged_version_activates_by_time_everywhere(fresh):
    svc = _svc()
    change = service.stage(fresh, svc.master, "tester")
    with pytest.raises(Refused, match="activates at"):
        service.activate(fresh, "tester")
    _age(fresh, change.kid, "activate_at", service.DEFAULT_ACTIVATION_DELAY_SECS + 1)
    # Sealing moves before the activation is recorded: by time alone.
    assert key_id(svc.seal_row(X, "after")) == change.kid
    done = service.activate(fresh, "tester")
    assert done.kid == change.kid and done.details["previous_kid"].startswith("boot-")
    assert [r.state for r in read_rows(fresh.connect())] == ["decrypt_only", "active"]


def test_the_activation_delay_has_a_floor(fresh):
    svc = _svc()
    with pytest.raises(Invalid, match="300"):
        service.stage(fresh, svc.master, "tester", 299)
    service.stage(fresh, svc.master, "tester", 300)
    with pytest.raises(Refused, match="already staged"):
        service.stage(fresh, svc.master, "tester", 300)


def test_a_process_seals_with_no_keyring_older_than_two_intervals(fresh):
    """The table cannot be read and the keyring is stale: sealing is
    refused, opening goes on."""
    svc = _svc()
    sealed = svc.seal_row(X, "x")
    now = [1000.0]
    broken = [False]

    def reader():
        if broken[0]:
            raise RuntimeError("database unavailable")
        return _reader(fresh)()

    rt = keyring_runtime.KeyringRuntime(reader, reload_every=30, clock=lambda: now[0])
    keyring_runtime._runtime = rt
    assert svc.open_row(X, sealed) == "x"
    broken[0] = True
    now[0] += 45  # stale for refreshing, not past two intervals
    assert key_id(svc.seal_row(X, "y"))
    now[0] += 30
    with pytest.raises(NotLoaded):
        svc.seal_row(X, "z")
    assert svc.open_row(X, sealed) == "x"


def test_a_change_that_would_lose_a_key_in_use_is_refused_and_the_running_keyring_stays(fresh):
    svc = _svc()
    kid = _rotate_to_active(fresh, svc)
    sealed = svc.seal_row(X, "under the new version")
    events: List[str] = []
    from app.services.keyring import audit
    remove = audit.add_sink(lambda name, fields: events.append(name))
    try:
        with fresh.begin() as c:
            c.execute(text("DELETE FROM keyring_versions"))
        assert keyring_runtime.runtime().refresh() is False
    finally:
        remove()
    assert "keyring_change_refused" in events
    assert svc.open_row(X, sealed) == "under the new version"
    assert key_id(svc.seal_row(X, "still")) == kid


# --- a whole rotation ---------------------------------------------------------------------------


def test_a_rotation_moves_every_sealed_column_and_retires_the_old_version(fresh):
    svc = _svc()
    plain = _seed(fresh, svc)
    token_row = _token_key(fresh, svc)
    boot = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    new = _rotate_to_active(fresh, svc)

    reports = _pass(fresh, svc)
    assert reports["mcp_servers.auth_token"].rewrapped == len(plain)
    assert reports["guardrail_configs.providers"].rewrapped == 1
    assert reports["policy_bundles.yaml_content"].rewrapped == 1
    assert reports["brutor_token_keys.private_key_encrypted"].rewrapped == 1
    assert all(r.remaining_total() == 0 for r in reports.values())

    for ident, value in plain.items():
        stored = _value(fresh, "mcp_servers", "auth_token", "id", ident)
        assert key_id(stored) == new and svc.open_row(MCP(ident), stored) == value
    providers = json.loads(_value(fresh, "guardrail_configs", "providers", "id", "k3-gr"))
    assert svc.open_row(GR.at("/0/api_key"), providers[0]["api_key"]) == "gr-key"
    assert key_id(providers[0]["config"]["aws_secret_access_key"]) == new
    # Each sealed again for its own place: not for the other's.
    with pytest.raises(ValueError):
        svc.open_row(GR.at("/0/config/aws_secret_access_key"), providers[0]["api_key"])
    assert providers[0]["config"]["region"] == "eu-west-1"
    yaml = _value(fresh, "policy_bundles", "yaml_content", "id", "k3-pb")
    import yaml as yaml_parser

    token = yaml_parser.safe_load(yaml)["spec"]["providers"][0]["api_key"]
    assert key_id(token) == new and svc.open_row(PB.at("/spec/providers/0/api_key"), token) == "yaml-key"
    assert "region: eu" in yaml and "# the key" in yaml
    # The token key: still sealed for its row, now under the new version.
    from app.services.brutor_token_keys import private_key_context
    with fresh.connect() as c:
        tenant, kid, sealed = c.execute(text(
            "SELECT tenant_id, kid, private_key_encrypted FROM brutor_token_keys WHERE id = :i"), {"i": token_row}).one()
    assert key_id(sealed) == new
    assert "PRIVATE KEY" in svc.decrypt_for(Purpose.TOKEN_SIGNING_KEY, private_key_context(tenant, kid), sealed)

    # The status says what is left; the report is recorded per column.
    status = service.status(fresh, svc.master)
    assert status["encrypting_kid"] == new
    assert {r["store"] for r in status["reencryption"]} == {c.name for c in SEALED_COLUMNS}

    # Retirement: refused before every component has seen the activation,
    # then done; a value under it is refused by name from then on.
    with pytest.raises(Refused, match="decrypted only since"):
        service.retire(fresh, "tester", boot, split_asserted_ids=True)
    _age(fresh, boot, "deactivated_at", WAIT + 1)
    service.retire(fresh, "tester", boot, split_asserted_ids=True)
    ring = keyring_runtime.runtime().keyring(svc.master, sealing=False)
    with pytest.raises(RetiredKid):
        ring.decrypting(boot)
    with pytest.raises(Refused, match="retired; only a decrypt_only"):
        service.retire(fresh, "tester", boot, split_asserted_ids=True)


def test_every_column_that_holds_an_envelope_is_listed(fresh):
    """A scan of every text and JSON column of the installed schema, after
    the install's seed and the writers above: a column holding an envelope
    that the re-encryption job does not know fails here."""
    svc = _svc()
    _seed(fresh, svc, n=1)
    _token_key(fresh, svc)
    listed = set(by_name())
    found = set()
    with fresh.connect() as c:
        columns = c.execute(text(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public' "
            "AND data_type IN ('text', 'character varying', 'json', 'jsonb')")).all()
        for table, column in columns:
            if c.execute(text(f'SELECT 1 FROM "{table}" WHERE "{column}"::text LIKE :p LIMIT 1'),
                         {"p": "%bk1.%"}).first():
                found.add(f"{table}.{column}")
    assert found, "the seed wrote no envelope"
    assert found <= listed, f"columns with envelopes the re-encryption job does not know: {sorted(found - listed)}"


def test_every_listed_column_holds_an_envelope_or_null(fresh):
    """No clear text and no stand-in in a sealed column: after the install's
    seed and the writers above, every value of every listed column is an
    envelope or NULL (in a JSON or YAML column: every secret key)."""
    svc = _svc()
    _seed(fresh, svc, n=1)
    _token_key(fresh, svc)
    found = []
    for column in SEALED_COLUMNS:
        for key, value, _ctx in reencrypt.pages(fresh, column):
            found += [f"{column.name}[{key}]: {where}" for where in reencrypt.clear_text(column, value)]
    assert found == [], found


@pytest.mark.parametrize("name,value,found", [
    ("llm_model.api_key", "not-needed", ["(the value)"]),
    ("llm_model.api_key", "", ["(the value)"]),
    ("guardrail_configs.providers", '[{"api_key": "sk-clear", "config": {"aws_session_token": ""}}]', ["/0/api_key"]),
    ("audit_export_destinations.config", '{"token_encrypted": "clear", "bucket": "b"}', ["/token_encrypted"]),
    ("policy_bundles.yaml_content", "spec:\n  - api_key: sk-clear\n", ["/spec/0/api_key"]),
    # Not a document the scan can read: each line that names a secret.
    ("policy_bundles.yaml_content", "spec: [\n  api_key: sk-clear\n", ["api_key"]),
])
def test_the_clear_text_scan_finds_each_shape(name, value, found):
    assert reencrypt.clear_text(by_name()[name], value) == found
    assert reencrypt.clear_text(by_name()[name], None) == []


def test_the_retirement_waits_for_the_longest_registered_overlap(fresh):
    """Past the activation floor is not enough: a run handle made under the
    old version lives 24 h after its last step, and an approval's content
    binding is checked up to seven days and an hour after it was made, plus
    60 s of skew: the wait is the longest of them."""
    svc = _svc()
    boot = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    _rotate_to_active(fresh, svc)
    _pass(fresh, svc)
    _age(fresh, boot, "deactivated_at", keyring_runtime.ACTIVATION_FLOOR_SECS + 1)
    with pytest.raises(Refused, match=f"retired {WAIT} seconds after that at the earliest"):
        service.retire(fresh, "tester", boot, split_asserted_ids=True)
    assert WAIT == 7 * 24 * 3600 + 3600 + 60  # 608,460 s
    _age(fresh, boot, "deactivated_at", WAIT)
    service.retire(fresh, "tester", boot, split_asserted_ids=True)


def test_a_retired_versions_wrapped_root_is_destroyed(fresh):
    """Retiring erases the wrap in the same statement: the row keeps the key
    id (so a value under it is refused by name), never the root."""
    svc = _svc()
    old = _rotate_to_active(fresh, svc)
    newer = _rotate_to_active(fresh, svc)
    assert newer != old
    with fresh.connect() as c:
        backup = c.execute(text("SELECT wrapped_root FROM keyring_versions WHERE kid = :k"), {"k": old}).scalar()
    assert backup
    _pass(fresh, svc)
    _age(fresh, old, "deactivated_at", WAIT + 1)
    change = service.retire(fresh, "tester", old)
    assert change.details["root"] == "destroyed"
    with fresh.connect() as c:
        origin, backend, wrapped, state = c.execute(text(
            "SELECT origin, backend, wrapped_root, state FROM keyring_versions WHERE kid = :k"), {"k": old}).one()
    assert (origin, backend, wrapped, state) == ("destroyed", None, None, "retired")
    ring = keyring_runtime.runtime().keyring(svc.master, sealing=False)
    with pytest.raises(RetiredKid):
        ring.decrypting(old)
    # Putting the wrap back (from a backup of the table) brings nothing back:
    # a retired version never decrypts again, and a destroyed root is not a root.
    with pytest.raises(IntegrityError):
        with fresh.begin() as c:
            c.execute(text("UPDATE keyring_versions SET wrapped_root = :b WHERE kid = :k"), {"b": backup, "k": old})


def test_a_cited_version_is_never_retired(fresh):
    """A version that a kept record still cites (a run fact's MAC, a keyed
    record reference) is never retired, however long ago it stopped sealing."""
    from app.services.keyring import citations

    svc = _svc()
    boot = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    _rotate_to_active(fresh, svc)
    _pass(fresh, svc)
    _age(fresh, boot, "deactivated_at", WAIT + 1)
    with fresh.begin() as c:
        c.execute(text("CREATE TABLE k3_fact_records (id serial PRIMARY KEY, kid text NOT NULL)"))
        c.execute(text("INSERT INTO k3_fact_records (kid) VALUES (:k), (:k)"), {"k": boot})
    citations.register(citations.Citation(
        "k3_fact_records", Purpose.FACT_HMAC, "SELECT count(*) FROM k3_fact_records WHERE kid = :kid"))
    try:
        with pytest.raises(Refused, match="2 records still cite"):
            service.retire(fresh, "tester", boot, split_asserted_ids=True)
        with fresh.begin() as c:
            c.execute(text("DELETE FROM k3_fact_records"))
        service.retire(fresh, "tester", boot, split_asserted_ids=True)
    finally:
        citations.unregister("k3_fact_records")
        with fresh.begin() as c:
            c.execute(text("DROP TABLE k3_fact_records"))
    with pytest.raises(ValueError, match="not a purpose whose records cite"):
        citations.Citation("x", Purpose.AT_REST, "SELECT 0 WHERE :kid = :kid")


def test_the_asserted_ids_version_is_retired_only_as_an_acknowledged_split(fresh):
    """The asserted run and session ids are keyed by the keying version (the
    oldest that decrypts), which no rotation moves: its retirement gives
    every asserted id a new key, so a run or a session a client asserts again
    starts anew. Refused unless acknowledged, and checked under the change
    lock: retiring a later version never splits."""
    from app.services.keyring import audit

    svc = _svc()
    ring = lambda: keyring_runtime.runtime().keyring(svc.master, sealing=False)  # noqa: E731
    boot = ring().encrypting_kid(keyring_runtime.now())
    key = ring().derive_stable(Purpose.ASSERTED_ID, b"asserted-ids/8:tenant-a")
    assert key.kid == boot
    second = _rotate_to_active(fresh, svc)
    third = _rotate_to_active(fresh, svc)
    _pass(fresh, svc)
    # The rotations moved the encrypting version, not the asserted ids' key.
    assert ring().encrypting_kid(keyring_runtime.now()) == third
    assert ring().keying_kid() == boot
    assert ring().derive_stable(Purpose.ASSERTED_ID, b"asserted-ids/8:tenant-a").key == key.key
    for kid in (boot, second):
        _age(fresh, kid, "deactivated_at", WAIT + 1)
    # A later version retires as before, asking for nothing.
    service.retire(fresh, "tester", second)
    assert ring().keying_kid() == boot
    with pytest.raises(Refused, match=f"{boot} keys the asserted run and session ids.*split_asserted_ids"):
        service.retire(fresh, "tester", boot)
    assert {r.kid: r.state for r in read_rows(fresh.connect())}[boot] == "decrypt_only"
    events = []
    remove = audit.add_sink(lambda event, fields: events.append((event, fields)))
    try:
        change = service.retire(fresh, "tester", boot, split_asserted_ids=True)
    finally:
        remove()
    assert change.details["split_asserted_ids"] == {"from": boot, "to": third}
    assert ("asserted_ids_split", {"from": boot, "to": third, "actor": "tester"}) in events
    after = ring().derive_stable(Purpose.ASSERTED_ID, b"asserted-ids/8:tenant-a")
    assert after.kid == third and after.key != key.key
    status = service.status(fresh, svc.master)
    assert status["asserted_ids_kid"] == third
    assert [v["kid"] for v in status["versions"] if v["keys_asserted_ids"]] == [third]


def test_a_replica_whose_clock_is_behind_cannot_stage_a_version_that_sorts_first(fresh, monkeypatch):
    """Every component lists the versions oldest first by `created_at`, and
    the oldest that decrypts keys the asserted ids. A Control Plane replica
    whose clock is behind the one that staged the newest version would write
    a `created_at` that sorts before it, and at its activation silently
    become the keying version: refused, under the change lock, at or below
    the newest version's `created_at`; nothing is written. Once the clock is
    past it the stage goes ahead, listed last."""
    svc = _svc()
    ring = lambda: keyring_runtime.runtime().keyring(svc.master, sealing=False)  # noqa: E731
    second = _rotate_to_active(fresh, svc)
    rows = read_rows(fresh.connect())
    boot = rows[0].kid
    newest = max(r.created_at for r in rows)
    before = [(r.kid, r.state, r.created_at) for r in rows]
    for behind in (service.ACTIVATION_FLOOR_SECS + 100, 1, 0):
        monkeypatch.setattr(service, "now", lambda b=behind: newest - b)
        with pytest.raises(Refused, match=f"clock .*{newest - behind}.* at or before .*{newest}"):
            service.stage(fresh, svc.master, "replica-b")
        assert [(r.kid, r.state, r.created_at) for r in read_rows(fresh.connect())] == before
    monkeypatch.setattr(service, "now", lambda: newest + 1)
    third = service.stage(fresh, svc.master, "replica-b").kid
    assert [r.kid for r in read_rows(fresh.connect())] == [boot, second, third]
    assert ring().keying_kid() == boot


# --- faults ------------------------------------------------------------------------------------


def test_a_rotation_interrupted_part_way_loses_nothing_and_the_next_pass_finishes(fresh, monkeypatch):
    svc = _svc()
    plain = _seed(fresh, svc, n=20)
    boot = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    new = _rotate_to_active(fresh, svc)
    column = by_name()["mcp_servers.auth_token"]
    real = reencrypt.replace
    calls = [0]

    def dying(engine, col, key, expected, nxt):
        calls[0] += 1
        if calls[0] > 7:
            raise ConnectionError("the database went away")
        return real(engine, col, key, expected, nxt)

    monkeypatch.setattr(reencrypt, "replace", dying)
    results = reencrypt.run_locked(fresh, svc, [column], page_size=5)
    assert results[0][2] and "went away" in results[0][2]
    monkeypatch.setattr(reencrypt, "replace", real)
    kids = [key_id(_value(fresh, "mcp_servers", "auth_token", "id", i)) for i in plain]
    assert kids.count(new) == 7 and kids.count(boot) == 13
    # Old and new both decrypt meanwhile.
    for ident, value in plain.items():
        assert svc.open_row(MCP(ident), _value(fresh, "mcp_servers", "auth_token", "id", ident)) == value
    # The version cannot be retired while values are under it.
    _age(fresh, boot, "deactivated_at", WAIT + 1)
    with pytest.raises(Refused, match=r"stored values are still under .*mcp_servers.auth_token: 13"):
        service.retire(fresh, "tester", boot, split_asserted_ids=True)
    report = _pass(fresh, svc, [column])[column.name]
    assert (report.rewrapped, report.remaining_total()) == (13, 0)


def test_the_job_writes_each_value_bound_to_its_own_row(fresh):
    """What the job seals again it seals for the row it read it from: the
    table, the column, the key and the tenant. The value opens for its row
    and for no other, a row of the same column included; one copied into
    another row is refused and left as it is."""
    svc = _svc()
    _seed(fresh, svc, n=2)
    copied = _value(fresh, "mcp_servers", "auth_token", "id", "k3-mcp-00")
    _insert(fresh, "mcp_servers", {"id": "'k3-mcp-copy'", "name": "'c'", "auth_token": ":v"}, {"v": copied})
    new = _rotate_to_active(fresh, svc)
    column = by_name()["mcp_servers.auth_token"]
    report = _pass(fresh, svc, [column])[column.name]
    assert (report.rewrapped, report.failed) == (2, 1)
    stored = _value(fresh, "mcp_servers", "auth_token", "id", "k3-mcp-01")
    assert key_id(stored) == new
    assert svc.open_row(MCP("k3-mcp-01"), stored) == "mcp-token-1"
    for other in (MCP("k3-mcp-00"), Row("mcp_servers", "auth_token", "k3-mcp-01", "another-tenant"),
                  Row("mcp_registry_configs", "auth_token", "k3-mcp-01", "default"), X):
        with pytest.raises(ValueError):
            svc.open_row(other, stored)
    assert _value(fresh, "mcp_servers", "auth_token", "id", "k3-mcp-copy") == copied
    providers = json.loads(_value(fresh, "guardrail_configs", "providers", "id", "k3-gr"))
    assert key_id(providers[0]["api_key"]) != new  # not this pass's column
    _pass(fresh, svc, [by_name()["guardrail_configs.providers"]])
    providers = json.loads(_value(fresh, "guardrail_configs", "providers", "id", "k3-gr"))
    assert key_id(providers[0]["api_key"]) == new
    assert svc.open_row(GR.at("/0/config/aws_secret_access_key"), providers[0]["config"]["aws_secret_access_key"]) == "gr-aws"
    with pytest.raises(ValueError):
        svc.open_row(Row("guardrail_configs", "providers", "k3-other", "default").at("/0/api_key"), providers[0]["api_key"])


def test_an_envelope_moved_to_another_place_of_its_document_is_refused(fresh):
    """Inside a document, each envelope is sealed again for its own place:
    one copied from one place to another (a provider's key into another
    entry, a YAML secret under another key) does not open there and is
    reported, and the document is left as it is."""
    svc = _svc()
    first = svc.seal_row(GR.at("/0/api_key"), "gr-key")
    providers = [{"provider": "a", "api_key": first}, {"provider": "b", "api_key": first}]
    _insert(fresh, "guardrail_configs", {"id": "'k3-gr'", "name": "'k3-gr'", "providers": "CAST(:p AS json)"},
            {"p": json.dumps(providers)})
    token = svc.seal_row(PB.at("/spec/a/api_key"), "yaml-key")
    yaml = f"spec:\n  a:\n    api_key: {token}\n  b:\n    api_key: {token}\n"
    _insert(fresh, "policy_bundles", {"id": "'k3-pb'", "name": "'k3-pb'", "yaml_content": ":y",
                                     "scope_group_id": "(SELECT id FROM resource_groups WHERE tenant_id = 'default' LIMIT 1)"},
            {"y": yaml})
    _rotate_to_active(fresh, svc)
    reports = _pass(fresh, svc, [by_name()["guardrail_configs.providers"], by_name()["policy_bundles.yaml_content"]])
    for name in ("guardrail_configs.providers", "policy_bundles.yaml_content"):
        assert (reports[name].rewrapped, reports[name].failed) == (0, 1), reports[name]
    assert json.loads(_value(fresh, "guardrail_configs", "providers", "id", "k3-gr")) == providers
    assert _value(fresh, "policy_bundles", "yaml_content", "id", "k3-pb") == yaml


def test_a_yaml_document_whose_envelopes_have_no_place_each_is_reported(fresh):
    """An alias puts one envelope at two places: it is not sealed again,
    and the pass says why."""
    svc = _svc()
    token = svc.seal_row(PB.at("/spec/a/api_key"), "yaml-key")
    yaml = f"spec:\n  a:\n    api_key: &k {token}\n  b:\n    api_key: *k\n"
    _insert(fresh, "policy_bundles", {"id": "'k3-pb'", "name": "'k3-pb'", "yaml_content": ":y",
                                     "scope_group_id": "(SELECT id FROM resource_groups WHERE tenant_id = 'default' LIMIT 1)"},
            {"y": yaml})
    _rotate_to_active(fresh, svc)
    report = _pass(fresh, svc, [by_name()["policy_bundles.yaml_content"]])["policy_bundles.yaml_content"]
    assert (report.rewrapped, report.failed) == (0, 1)
    assert _value(fresh, "policy_bundles", "yaml_content", "id", "k3-pb") == yaml


def test_a_value_under_another_key_is_reported_left_and_never_written(fresh):
    svc = _svc()
    _seed(fresh, svc, n=2)
    foreign = _svc("another-installations-master-secret-0123456789").seal_row(MCP("k3-mcp-foreign"), "theirs")
    _insert(fresh, "mcp_servers", {"id": "'k3-mcp-foreign'", "name": "'f'", "auth_token": ":v"}, {"v": foreign})
    _rotate_to_active(fresh, svc)
    column = by_name()["mcp_servers.auth_token"]
    report = _pass(fresh, svc, [column])[column.name]
    assert (report.rewrapped, report.failed) == (2, 1)
    assert report.remaining == {key_id(foreign): 1}
    assert _value(fresh, "mcp_servers", "auth_token", "id", "k3-mcp-foreign") == foreign
    with pytest.raises(UnknownKid):
        svc.open_row(MCP("k3-mcp-foreign"), foreign)


def test_a_process_with_the_wrong_master_secret_loads_no_keyring(fresh):
    svc = _svc()
    _rotate_to_active(fresh, svc)
    wrong = _svc("another-installations-master-secret-0123456789")
    with pytest.raises(Exception, match="another master secret"):
        wrong.seal_row(X, "x")


def test_a_value_under_a_retired_version_is_refused_by_name(fresh):
    svc = _svc()
    old = svc.seal_row(X, "old")
    boot = key_id(old)
    _rotate_to_active(fresh, svc)
    # Nothing in the sealed columns is under it: the value above is kept
    # outside them, as a backup would keep it.
    _pass(fresh, svc)
    _age(fresh, boot, "deactivated_at", WAIT + 1)
    service.retire(fresh, "tester", boot, split_asserted_ids=True)
    with pytest.raises(RetiredKid):
        svc.open_row(X, old)


def test_concurrent_writers_and_two_passes_lose_no_write(fresh):
    """Writers keep sealing new values while two passes run at once, without
    the lock: every row ends with its writer's last value, and every value
    is under the new version after one more pass."""
    svc = _svc()
    plain = _seed(fresh, svc, n=30)
    new = _rotate_to_active(fresh, svc)
    column = by_name()["mcp_servers.auth_token"]
    last: Dict[str, str] = dict(plain)
    lock = threading.Lock()
    stop = threading.Event()

    def writer(ids: List[str]) -> None:
        n = 0
        while not stop.is_set():
            for ident in ids:
                n += 1
                value = f"{ident}-write-{n}"
                with fresh.begin() as c:
                    c.execute(text("UPDATE mcp_servers SET auth_token = :v WHERE id = :i"),
                              {"v": svc.seal_row(MCP(ident), value), "i": ident})
                with lock:
                    last[ident] = value

    ids = sorted(plain)
    writers = [threading.Thread(target=writer, args=(ids[i::3],)) for i in range(3)]
    passes = [threading.Thread(target=reencrypt.run_pass, args=(fresh, svc, column, 4)) for _ in range(2)]
    for t in writers + passes:
        t.start()
    for t in passes:
        t.join()
    stop.set()
    for t in writers:
        t.join()
    for ident in ids:
        assert svc.open_row(MCP(ident), _value(fresh, "mcp_servers", "auth_token", "id", ident)) == last[ident]
    report = reencrypt.run_pass(fresh, svc, column)
    assert report.remaining_total() == 0
    assert {key_id(_value(fresh, "mcp_servers", "auth_token", "id", i)) for i in ids} == {new}


def test_a_row_changed_between_read_and_write_is_left_to_its_writer(fresh, monkeypatch):
    """Compare and set, made deterministic: the writer changes a row after
    the pass read it and before the pass writes. The pass writes nothing
    there, counts a conflict, and the writer's value stays."""
    svc = _svc()
    plain = _seed(fresh, svc, n=3)
    new = _rotate_to_active(fresh, svc)
    column = by_name()["mcp_servers.auth_token"]
    target = sorted(plain)[1]
    real_plan = reencrypt.plan

    def writer_between(col, value, context, rewrap):
        out = real_plan(col, value, context, rewrap)
        if col is column and value == _value(fresh, "mcp_servers", "auth_token", "id", target) \
                and svc.open_row(MCP(target), value) == plain[target]:
            with fresh.begin() as c:
                c.execute(text("UPDATE mcp_servers SET auth_token = :v WHERE id = :i"),
                          {"v": svc.seal_row(MCP(target), "the writer's value"), "i": target})
        return out

    monkeypatch.setattr(reencrypt, "plan", writer_between)
    report = reencrypt.run_pass(fresh, svc, column)
    assert (report.rewrapped, report.conflicts) == (2, 1)
    stored = _value(fresh, "mcp_servers", "auth_token", "id", target)
    assert svc.open_row(MCP(target), stored) == "the writer's value" and key_id(stored) == new


def test_one_leader_runs_the_job(fresh):
    svc = _svc()
    with fresh.connect() as held:
        assert held.execute(text("SELECT pg_try_advisory_lock(hashtext(:l))"), {"l": reencrypt.LOCK}).scalar()
        assert reencrypt.run_locked(fresh, svc) is None
        held.execute(text("SELECT pg_advisory_unlock(hashtext(:l))"), {"l": reencrypt.LOCK})
        held.commit()
    # The core gateway's pass holds the same lock, transaction-scoped.
    with fresh.connect() as core:
        with core.begin():
            assert core.execute(text("SELECT pg_try_advisory_xact_lock(hashtext('brutor.keyring.reencrypt'))")).scalar()
            assert reencrypt.run_locked(fresh, svc) is None
    assert reencrypt.run_locked(fresh, svc) is not None


def test_a_job_that_cannot_ask_for_the_lock_runs_nothing(fresh):
    class Unreachable:
        def connect(self):
            raise ConnectionError("no database")

    assert reencrypt.run_locked(Unreachable(), _svc()) is None


def test_rewrap_moves_every_root_to_a_new_master_secret(fresh):
    svc = _svc()
    _seed(fresh, svc, n=2)
    boot = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    new = _rotate_to_active(fresh, svc)
    new_master = b"the-next-encryption-key-of-the-installation-0123"
    with pytest.raises(Refused, match="bootstrap version"):
        service.rewrap(fresh, svc.master, new_master, "tester")
    _pass(fresh, svc)
    _age(fresh, boot, "deactivated_at", WAIT + 1)
    service.retire(fresh, "tester", boot, split_asserted_ids=True)
    sealed = _value(fresh, "mcp_servers", "auth_token", "id", "k3-mcp-00")
    service.rewrap(fresh, svc.master, new_master, "tester")
    # A process with the new master reads every value; the old master loads nothing.
    keyring_runtime.configure(reader=_reader(fresh), reload_every=30)
    assert _svc(new_master.decode()).open_row(MCP("k3-mcp-00"), sealed) == "mcp-token-0"
    assert key_id(sealed) == new
    with pytest.raises(Exception, match="another master secret"):
        _svc().open_row(MCP("k3-mcp-00"), sealed)


# --- verification: every envelope opened, nothing written --------------------------------------


def _snapshot(engine, columns):
    out = {}
    for column in columns:
        with engine.connect() as c:
            out[column.name] = c.execute(text(
                f"SELECT {column.key}::text, {column.column}::text FROM {column.table} ORDER BY 1")).all()
    return out


def test_the_verification_opens_every_shape_and_writes_nothing(fresh):
    svc = _svc()
    _seed(fresh, svc, n=3)
    _token_key(fresh, svc)
    names = ("mcp_servers.auth_token", "guardrail_configs.providers", "policy_bundles.yaml_content",
             "brutor_token_keys.private_key_encrypted")
    columns = [by_name()[n] for n in names if n in by_name()]
    assert len(columns) >= 3
    before = _snapshot(fresh, columns)
    reports = {c.name: r for c, r, e in reencrypt.verify_all(fresh, svc, columns) if e is None}
    assert set(reports) == {c.name for c in columns}
    assert reports["mcp_servers.auth_token"].opened >= 3
    assert reports["guardrail_configs.providers"].opened == 2  # both envelopes of the document
    assert reports["policy_bundles.yaml_content"].opened == 1
    assert all(r.failed == 0 for r in reports.values()), {n: r.to_dict() for n, r in reports.items()}
    assert _snapshot(fresh, columns) == before


def test_the_verification_reports_a_value_that_does_not_open(fresh):
    svc = _svc()
    _seed(fresh, svc, n=2)
    foreign = _svc("another-installations-master-secret-0123456789").seal_row(MCP("k3-mcp-foreign"), "theirs")
    _insert(fresh, "mcp_servers", {"id": "'k3-mcp-foreign'", "name": "'f'", "auth_token": ":v"}, {"v": foreign})
    moved = svc.seal_row(MCP("k3-mcp-00"), "bound to another row")
    _insert(fresh, "mcp_servers", {"id": "'k3-mcp-moved'", "name": "'m'", "auth_token": ":v"}, {"v": moved})
    column = by_name()["mcp_servers.auth_token"]
    report = reencrypt.verify_pass(fresh, svc, column)
    assert report.failed == 2, report.to_dict()
    assert report.by_kid[key_id(foreign)] == 1
    text_of_report = json.dumps(report.to_dict())
    assert "theirs" not in text_of_report and "mcp-token" not in text_of_report


def test_the_verification_under_another_master_secret_opens_nothing(fresh):
    svc = _svc()
    _seed(fresh, svc, n=2)
    column = by_name()["mcp_servers.auth_token"]
    wrong = _svc("another-installations-master-secret-0123456789")
    results = reencrypt.verify_all(fresh, wrong, [column])
    (_c, report, error), = results
    assert error is not None or (report.opened == 0 and report.failed >= 2)
