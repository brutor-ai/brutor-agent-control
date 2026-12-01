# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Erasure and a delegate's outcome basis (Postgres)

The audit chain seals a record id a delegate named only as a keyed hash; the
clear id and the raw basis text sit beside it, outside the chain, in
`proxy_logs.outcome_basis_clear`. Over a seeded, sealed chain:

  * erasure **by record** recomputes the hash under every key version the
    tenant retains, and erases exactly the outbound rows whose sealed basis
    names the record (not another record, kind or tenant), through the
    partial GIN index; the row loses its bodies, headers, direct identifiers
    and its clear basis, and keeps the sealed hash;
  * erasure **by person** also clears the clear basis of the person's rows;
  * a dry run counts and changes nothing;
  * the erasure event's fingerprint is made of keyed hashes, never the
    clear id; its kinds say `record`;
  * the chain verifies after each erasure, and a change to a sealed column
    is still caught;
  * without the tenant's record-id key nothing is erased (503).
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.data_erasure import create_data_erasure_router
from app.core.logging_system import BrutorLogger
from app.database.models.data_erasure import DataErasureEvent
from app.database.models.end_user import EndUser
from app.database.models.proxy_log import ProxyLog
from app.services import record_id
from app.services.audit_chain_canonical import CANONICAL_VERSION, GENESIS_HASH, hash_row, verify_rows
from app.services.data_erasure import subject_fingerprint
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

TENANT = "t1"
OTHER = "t2"
KEY_A = bytes(range(32))
KEY_B = bytes(range(32, 64))
#: The two keyring versions the keys belong to (their key ids).
KID1, KID2 = "kr-00000000000a", "kr-00000000000b"
RECORD = ("application", "APP-20261118-0001")
OTHER_RECORD = ("application", "APP-20261118-0002")
T0 = datetime(2026, 11, 18, 10, 2, 12, tzinfo=timezone.utc)
CHAIN_COLUMNS = ("chain_id", "chain_seq", "prev_hash", "row_hash", "chain_version")


def _sealed_basis(keys, kid, tenant, records, raw):
    """What the gateway stores for a basis naming `records`: the sealed
    object and its clear counterpart."""
    sealed = {
        "carrier": "header",
        "received_at": "2026-11-18T10:02:12.000000Z",
        "raw_hmac": record_id.seal_raw(tenant, raw, kid, source=keys),
        "records": [
            {"kind": k, "id_hmac": record_id.seal_record(tenant, k, i, kid, source=keys), "version": "14"}
            for k, i in records
        ],
        "as_of": "2026-11-18T10:02:11.000000Z",
        "ruleset": "fc-rules@2026.11.3",
        "expires_effective": "2026-11-18T10:17:11.000000Z",
    }
    clear = {"raw": raw, "records": [{"kind": k, "id": i, "version": "14"} for k, i in records]}
    return sealed, clear


def _raw(records):
    return "; ".join(f"record={k}:{i}@14" for k, i in records) + "; as_of=2026-11-18T10:02:11Z"


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_pg_database("pc_p8k_erasure")


@pytest.fixture
def keys():
    """Two retained key versions, the second sealing now: a row sealed
    before the rotation must be found too."""
    k = record_id.FixedRecordIdKeys({KID1: KEY_A, KID2: KEY_B}, current=KID2)
    previous = record_id.configure(k)
    yield k
    record_id.configure(previous)


@pytest.fixture(scope="module")
def harness(database_url):
    built = build_admin_harness([create_data_erasure_router(BrutorLogger("p8-erasure"))],
                                logger_name="p8-erasure", database_url=database_url)
    yield built
    built.close()


@pytest.fixture
def h(harness, keys):
    state = {}

    def seed(s):
        alice = EndUser(tenant_id=TENANT, username="alice", email="alice@example.com", is_active=True,
                        password_hash="x")
        s.add(alice)
        s.flush()
        state["alice"] = alice.id

        def outbound(rid, tenant, kid, records, i, **kw):
            sealed, clear = _sealed_basis(keys, kid, tenant, records, _raw(records))
            return ProxyLog(
                id=rid, tenant_id=tenant, timestamp=T0 + timedelta(seconds=i), proxy_type="a2a",
                proxy_subtype="outbound", end_user_session_id="sess", http_method="POST",
                endpoint="/v1/a2a/fraud", success=True, http_status_code=200,
                outcome_id="screening_completed.clear", outcome_basis=sealed,
                outcome_basis_clear=clear, outcome_basis_conformance="ok",
                request_body_preview=json.dumps({"application_id": records[0][1]}),
                response_body_preview="screened", client_ip="10.1.2.3", user_agent="screening-agent",
                **kw,
            )

        s.add_all([
            # The record, sealed under key version 1 (before the rotation) …
            outbound("pl-k1", TENANT, KID1, [RECORD], 1, gateway_user_id="svc-key"),
            # … and under version 2, beside another record.
            outbound("pl-k2", TENANT, KID2, [OTHER_RECORD, RECORD], 2, gateway_user_id="svc-key"),
            # Another record only: untouched by the record erasure.
            outbound("pl-other", TENANT, KID2, [OTHER_RECORD], 3, gateway_user_id="svc-key"),
            # The same id under another kind: another record.
            outbound("pl-kind", TENANT, KID2, [("case", RECORD[1])], 4, gateway_user_id="svc-key"),
            # The same kind and id in another tenant: another tenant's record.
            outbound("pl-tenant", OTHER, KID2, [RECORD], 5, gateway_user_id="svc-key"),
            # Alice's own delegation: reached by erasure by person.
            outbound("pl-alice-a2a", TENANT, KID2, [("application", "APP-ALICE")], 6,
                     gateway_user_id=str(alice.id), idp_user_email="alice@example.com"),
            # Alice's model call: no basis.
            ProxyLog(id="pl-alice-llm", tenant_id=TENANT, timestamp=T0 + timedelta(seconds=7),
                     proxy_type="llm", end_user_session_id="sess", http_method="POST",
                     endpoint="/v1/chat", success=True, gateway_user_id=str(alice.id),
                     request_body_preview="hello"),
        ])

    harness.seed(seed)
    _seal_chain(harness.engine)
    harness.state = state
    yield harness
    with harness.engine.begin() as c:
        c.execute(text("TRUNCATE proxy_logs, data_erasure_events, end_users CASCADE"))


def _rows(engine, tenant=None):
    sql = "SELECT * FROM proxy_logs" + (" WHERE tenant_id = :t" if tenant else "") + " ORDER BY chain_seq"
    with engine.connect() as c:
        return [dict(r) for r in c.execute(text(sql), {"t": tenant}).mappings()]


def _seal_chain(engine):
    """Seal the rows as the writer would, over what the database holds."""
    prev = GENESIS_HASH
    with engine.begin() as c:
        rows = [dict(r) for r in c.execute(text("SELECT * FROM proxy_logs ORDER BY timestamp, id")).mappings()]
        for seq, row in enumerate(rows):
            row_hash = hash_row(row, prev)
            c.execute(text(
                "UPDATE proxy_logs SET chain_id = 'chain-p8', chain_seq = :seq, prev_hash = :prev, "
                "row_hash = :h, chain_version = :v WHERE id = :id"
            ), {"seq": seq, "prev": prev, "h": row_hash, "v": CANONICAL_VERSION, "id": row["id"]})
            prev = row_hash


def _verifies(engine):
    report = verify_rows(_rows(engine))
    return report.ok and report.rows_checked == 7 and report.links_checked == 6, report


def _erase(h, body, tenant=TENANT):
    return h.client.post("/v1/admin/data-erasure", json=body, headers=h.headers(tenant))


def _by_id(engine):
    return {r["id"]: r for r in _rows(engine)}


def test_the_seeded_chain_verifies_and_a_sealed_edit_is_caught(h):
    assert _verifies(h.engine)[0]
    with h.engine.begin() as c:
        c.execute(text("UPDATE proxy_logs SET outcome_basis = jsonb_set(outcome_basis, '{ruleset}', "
                       "'\"fc-rules@9\"') WHERE id = 'pl-k1'"))
    assert verify_rows(_rows(h.engine)).rows_bad == ["pl-k1"]


def test_the_lookup_uses_the_partial_gin_index(h, keys):
    h_id = record_id.seal_record(TENANT, *RECORD, KID1, source=keys)
    probe = json.dumps({"records": [{"kind": RECORD[0], "id_hmac": h_id}]})
    with h.engine.connect() as c:
        c.execute(text("SET enable_seqscan = off"))
        # The predicate erasure by record builds (the tenant aside: on a
        # seven-row table the planner prefers a tenant index).
        plan = "\n".join(r[0] for r in c.execute(text(
            "EXPLAIN SELECT id FROM proxy_logs WHERE outcome_basis IS NOT NULL "
            "AND outcome_basis @> CAST(:p AS jsonb)"
        ), {"p": probe}))
    assert "ix_proxy_logs_outcome_basis_records" in plan, plan


def test_a_dry_run_by_record_counts_and_changes_nothing(h):
    before = _by_id(h.engine)
    r = _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}], "dry_run": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True
    assert body["counts"]["proxy_logs"] == 2
    assert body["counts"]["outcome_basis_clear"] == 2
    assert body["subject_kinds"] == ["record"]
    assert _by_id(h.engine) == before


def test_erasure_by_record_reaches_every_key_version_and_nothing_else(h, keys):
    before = _by_id(h.engine)
    r = _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}]})
    assert r.status_code == 200, r.text
    counts = r.json()["counts"]
    assert counts["proxy_logs"] == 2 and counts["outcome_basis_clear"] == 2
    # A record request names no person: nothing of a person is touched.
    assert counts["end_users"] == 0

    after = _by_id(h.engine)
    for rid in ("pl-k1", "pl-k2"):
        row = after[rid]
        assert row["outcome_basis_clear"] is None
        assert row["erased_at"] is not None
        for col in ("request_body_preview", "response_body_preview", "client_ip", "user_agent"):
            assert row[col] is None, col
        # The sealed hash stays, untouched.
        assert row["outcome_basis"] == before[rid]["outcome_basis"]
        assert row["row_hash"] == before[rid]["row_hash"]
    for rid in ("pl-other", "pl-kind", "pl-tenant", "pl-alice-a2a", "pl-alice-llm"):
        assert after[rid] == before[rid], rid

    ok, report = _verifies(h.engine)
    assert ok, report


def test_the_event_fingerprint_holds_keyed_hashes_only(h, keys):
    r = _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}]})
    assert r.status_code == 200, r.text
    event = r.json()
    current = record_id.seal_record(TENANT, *RECORD, KID2, source=keys)
    assert event["subject_fingerprint"] == subject_fingerprint({}, [current])
    with h.engine.connect() as c:
        stored = c.execute(text("SELECT row_to_json(e)::text FROM data_erasure_events e")).scalar()
    assert RECORD[1] not in stored
    # The same request later gives the same fingerprint (matchable), another
    # record another one.
    assert subject_fingerprint({}, [current]) != subject_fingerprint(
        {}, [record_id.seal_record(TENANT, *OTHER_RECORD, KID2, source=keys)])


def test_erasure_by_person_clears_the_clear_basis_of_their_rows(h):
    r = _erase(h, {"end_user_id": h.state["alice"]})
    assert r.status_code == 200, r.text
    counts = r.json()["counts"]
    assert counts["proxy_logs"] == 2
    assert counts["outcome_basis_clear"] == 1
    after = _by_id(h.engine)
    assert after["pl-alice-a2a"]["outcome_basis_clear"] is None
    assert after["pl-alice-a2a"]["outcome_basis"] is not None
    assert after["pl-alice-a2a"]["idp_user_email"] is None
    assert after["pl-k1"]["outcome_basis_clear"] is not None
    ok, report = _verifies(h.engine)
    assert ok, report


def test_a_person_and_records_in_one_request(h):
    r = _erase(h, {"end_user_id": h.state["alice"], "records": [{"kind": RECORD[0], "id": RECORD[1]}]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["counts"]["proxy_logs"] == 4
    assert body["counts"]["outcome_basis_clear"] == 3
    assert body["subject_kinds"] == ["end_user_id", "record"]
    assert _verifies(h.engine)[0]


def test_a_second_erasure_of_the_same_record_finds_nothing_left(h):
    body = {"records": [{"kind": RECORD[0], "id": RECORD[1]}]}
    assert _erase(h, body).status_code == 200
    again = _erase(h, body).json()["counts"]
    assert again["proxy_logs"] == 0 and again["outcome_basis_clear"] == 0


def test_another_tenant_erases_only_its_own_rows(h):
    r = _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}]}, tenant=OTHER)
    assert r.status_code == 200, r.text
    assert r.json()["counts"]["proxy_logs"] == 1
    after = _by_id(h.engine)
    assert after["pl-tenant"]["outcome_basis_clear"] is None
    assert after["pl-k1"]["outcome_basis_clear"] is not None


def test_without_the_record_id_key_nothing_is_erased(h):
    before = _by_id(h.engine)
    previous = record_id.configure(record_id.UnavailableRecordIdKeys())
    try:
        r = _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}]})
    finally:
        record_id.configure(previous)
    assert r.status_code == 503, r.text
    assert r.json()["detail"]["code"] == "record_key_unavailable"
    assert _by_id(h.engine) == before
    with h.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM data_erasure_events")).scalar() == 0


def test_erasure_by_person_needs_no_record_id_key(h):
    previous = record_id.configure(record_id.UnavailableRecordIdKeys())
    try:
        r = _erase(h, {"end_user_id": h.state["alice"]})
    finally:
        record_id.configure(previous)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("records", [
    [],
    [{"kind": "application", "id": f"APP-{i}"} for i in range(101)],
    [{"kind": "app:lication", "id": "APP-1"}],
    [{"kind": "application", "id": "APP 1"}],
    [{"kind": "application", "id": "x" * 129}],
    [{"kind": "k" * 65, "id": "APP-1"}],
    [{"kind": "application", "id": "APP-1", "version": "14"}],
    [{"kind": "application"}],
])
def test_a_malformed_record_request_is_refused(h, records):
    assert _erase(h, {"records": records}).status_code == 422


def test_one_hundred_records_are_accepted(h):
    r = _erase(h, {"records": [{"kind": "application", "id": f"APP-{i}"} for i in range(100)],
                   "dry_run": True})
    assert r.status_code == 200, r.text


def test_the_event_is_listed(h):
    _erase(h, {"records": [{"kind": RECORD[0], "id": RECORD[1]}]})
    s = h.Factory()
    try:
        events = s.query(DataErasureEvent).all()
        assert [e.subject_kinds for e in events] == [["record"]]
    finally:
        s.close()


def test_a_key_version_a_sealed_basis_cites_is_counted_for_the_keyring(h):
    """The keyring never retires a version a retained row cites: a sealed
    hash names its keyring version by its key id."""
    from app.services.keyring import citations

    names = {c.name for c in citations.registered()}
    assert {"record_id:proxy_logs", "record_id:ai_system_run_segments"} <= names
    with h.engine.begin() as c:
        for kid, at in (("kr-00000000000a", 10), ("kr-00000000000b", 20), ("kr-00000000000c", 30)):
            c.execute(text(
                "INSERT INTO keyring_versions (kid, state, origin, backend, key_ref, wrapped_root, salt, "
                "check_value, created_at, deactivated_at) VALUES (:k, 'decrypt_only', 'wrapped', 'local', "
                "'local:x', :w, :s, :c, :t, :t)"), {"k": kid, "w": b"w", "s": b"s" * 32, "c": b"c" * 16, "t": at})
    try:
        record_counts = {
            kid: {k: v for k, v in citations.count(h.engine, kid).items() if k.startswith("record_id:")}
            for kid in ("kr-00000000000a", "kr-00000000000b", "kr-00000000000c", "kr-unknown")
        }
    finally:
        with h.engine.begin() as c:
            c.execute(text("DELETE FROM keyring_versions"))
    # The first key: pl-k1 only; the second: the five rows sealed after the rotation.
    assert record_counts == {
        "kr-00000000000a": {"record_id:proxy_logs": 1},
        "kr-00000000000b": {"record_id:proxy_logs": 5},
        "kr-00000000000c": {},
        "kr-unknown": {},
    }
