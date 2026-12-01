# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `record-id` purpose in the Control Plane's keyring, the core's twin: the
per-tenant key of the keyed hashes of the business-record ids an outcome
basis names. A sealed chain row keeps only the hash and the key version it
was made under; erasure by record recomputes the hash under that version, so
a version a retained row cites is never retired, after any number of
rotations and any retention sweep that leaves such a row in place.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from app.services.keyring import citations, rotation
from app.services.keyring.purpose import Purpose, PurposeKind
from tests.test_keyring_vectors import _compute, _vectors

DAY = 24 * 3600
#: The longest audit retention a tenant can set (`log_days`).
LONGEST_AUDIT_RETENTION_DAYS = 3650


def _record_id() -> Purpose:
    p = Purpose.from_label("record-id")
    assert p is not None, "the record-id purpose is registered"
    return p


def test_record_id_is_a_cited_per_tenant_derive_purpose_and_not_record_ref():
    p = _record_id()
    assert (p.code, p.label) == (28, "record-id")
    assert Purpose.from_code(28) is p
    assert p.kind is PurposeKind.DERIVE
    assert p.cited
    # Kept by citation, not by time: it adds no overlap to every version's wait.
    assert p.min_decrypt_only_secs == 0
    others = max([rotation.ACTIVATION_FLOOR_SECS, *(q.min_decrypt_only_secs for q in Purpose if q is not p)])
    assert rotation.retirement_wait_secs() == others
    assert p is not Purpose.RECORD_REF
    # Its records can be registered as citations.
    citations.Citation("record_id_rows", p, "SELECT 0 WHERE :kid = :kid")


def test_the_twin_reproduces_the_published_record_id_keys():
    published = _vectors()
    assert published["purposes"]["record-id"] == {"cited": True, "min_decrypt_only_secs": 0, "rotates": True}
    computed = _compute()
    assert computed["purposes"]["record-id"] == published["purposes"]["record-id"]
    mine = [d for d in computed["derived"] if d["purpose"] == "record-id"]
    theirs = [d for d in published["derived"] if d["purpose"] == "record-id"]
    assert [d["context"] for d in theirs] == ["", "tenant-a"]
    assert mine == theirs


# --- on Postgres --------------------------------------------------------------------------------

pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

if os.environ.get("BRUTOR_PG_TESTS") == "1":
    from app.services.keyring import runtime as keyring_runtime, service
    from app.services.keyring.errors import Refused
    from tests.test_keyring_rotation_pg import WAIT, _age, _pass, _rotate_to_active, _svc, engine, fresh

    #: The Postgres fixtures, shared with the rotation suite.
    PG_FIXTURES = (engine, fresh)


def _chain_rows(engine, rows):
    with engine.begin() as c:
        c.execute(text("CREATE TABLE k28_chain_rows (id serial PRIMARY KEY, tenant text NOT NULL, "
                       "kid text NOT NULL, age_days integer NOT NULL)"))
        for tenant, kid, age in rows:
            c.execute(text("INSERT INTO k28_chain_rows (tenant, kid, age_days) VALUES (:t, :k, :a)"),
                      {"t": tenant, "k": kid, "a": age})
    citations.register(citations.Citation(
        "k28_chain_rows", _record_id(), "SELECT count(*) FROM k28_chain_rows WHERE kid = :kid"))


def _drop_chain_rows(engine):
    citations.unregister("k28_chain_rows")
    with engine.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS k28_chain_rows"))


@pg
def test_a_cited_record_id_version_survives_rotation(fresh):
    svc = _svc()
    first = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    key = keyring_runtime.runtime().keyring(svc.master, sealing=True).derive_with(first, _record_id(), b"tenant-a")
    _chain_rows(fresh, [("tenant-a", first, 0)])
    try:
        _rotate_to_active(fresh, svc)
        _rotate_to_active(fresh, svc)
        _pass(fresh, svc)
        _age(fresh, first, "deactivated_at", LONGEST_AUDIT_RETENTION_DAYS * DAY)
        with pytest.raises(Refused, match="1 records still cite"):
            service.retire(fresh, "tester", first, split_asserted_ids=True)
        ring = keyring_runtime.runtime().keyring(svc.master, sealing=False)
        assert ring.derive_with(first, _record_id(), b"tenant-a").key == key.key
    finally:
        _drop_chain_rows(fresh)


@pg
def test_a_cited_record_id_version_survives_the_retention_sweep(fresh):
    svc = _svc()
    first = keyring_runtime.runtime().keyring(svc.master, sealing=True).encrypting_kid(keyring_runtime.now())
    # tenant-a keeps its rows for the longest retention; tenant-k sets none (keeps them for ever).
    _chain_rows(fresh, [("tenant-a", first, LONGEST_AUDIT_RETENTION_DAYS + 1),
                        ("tenant-a", first, LONGEST_AUDIT_RETENTION_DAYS - 1),
                        ("tenant-k", first, 100 * 365)])
    try:
        _rotate_to_active(fresh, svc)
        _pass(fresh, svc)
        _age(fresh, first, "deactivated_at", WAIT + 100 * 365 * DAY)
        # The sweep deletes tenant-a's rows past its retention; the rest still cite.
        with fresh.begin() as c:
            c.execute(text("DELETE FROM k28_chain_rows WHERE tenant = 'tenant-a' AND age_days > :d"),
                      {"d": LONGEST_AUDIT_RETENTION_DAYS})
        with pytest.raises(Refused, match="2 records still cite"):
            service.retire(fresh, "tester", first, split_asserted_ids=True)
        # A later sweep removes tenant-a's last row; tenant-k's keeps the version.
        with fresh.begin() as c:
            c.execute(text("DELETE FROM k28_chain_rows WHERE tenant = 'tenant-a'"))
        with pytest.raises(Refused, match="1 records still cite"):
            service.retire(fresh, "tester", first, split_asserted_ids=True)
        assert keyring_runtime.runtime().keyring(svc.master, sealing=False).derive_with(
            first, _record_id(), b"tenant-k").key
        # With no citing row left (the tenant's rows went with it), it retires.
        with fresh.begin() as c:
            c.execute(text("DELETE FROM k28_chain_rows"))
        service.retire(fresh, "tester", first, split_asserted_ids=True)
    finally:
        _drop_chain_rows(fresh)
