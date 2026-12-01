# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An end user's metadata is stored as a JSON object.

`end_users.user_metadata` is a JSON column: the engine encodes the value it
is given. Code that hands it `json.dumps(...)` text stores a JSON *string*
holding the document (`"{\\"theme\\": \\"dark\\"}"`), and every reader of the
column (the gateway's Portal profile, which returns it as `metadata`, and
the Portal, which reads `metadata.autoConnectNonAuthServers`) then sees a
string, not the object. So each writer hands the column the object itself,
and each reader takes the object it reads back.

Read back on SQLite and (BRUTOR_PG_TESTS=1) Postgres with the database's own
JSON functions, so a double-encoded value cannot pass as an object.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from app.database.models.end_user import EndUser
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

PG = os.environ.get("BRUTOR_PG_TESTS") == "1"

DOC = {"theme": "dark", "autoConnectNonAuthServers": True, "n": 1e20, "nested": {"list": [1, "two", None]}}


@pytest.fixture(scope="module", params=["sqlite"] + (["postgres"] if PG else []))
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([])
        yield harness
        harness.close()
        return
    for url in throwaway_pg_database("end_user_metadata"):
        harness = build_admin_harness([], database_url=url)
        yield harness
        harness.close()


def _stored(h, user_id: int):
    """(the JSON type the database reports, the value the ORM reads back in a fresh session)."""
    fn = "json_typeof" if h.engine.dialect.name == "postgresql" else "json_type"
    with h.engine.connect() as c:
        kind = c.execute(text(f"SELECT {fn}(user_metadata) FROM end_users WHERE id = :i"), {"i": user_id}).scalar()
    s = h.Factory()
    try:
        value = s.get(EndUser, user_id).user_metadata
    finally:
        s.close()
    return kind, value


def _add(h, name: str, **fields) -> int:
    s = h.Factory()
    try:
        user = fields.pop("user", None) or EndUser(tenant_id="t1", username=name, password_hash="x", **fields)
        user.tenant_id = "t1"
        s.add(user)
        s.commit()
        return user.id
    finally:
        s.close()


def test_set_metadata_stores_an_object(h):
    user = EndUser(tenant_id="t1", username="meta-set", password_hash="x")
    user.set_metadata(DOC)
    kind, value = _stored(h, _add(h, "meta-set", user=user))
    assert kind == "object"
    assert value == DOC


def test_update_metadata_merges_into_the_stored_object(h):
    user = EndUser(tenant_id="t1", username="meta-upd", password_hash="x")
    user.set_metadata({"theme": "dark", "keep": 1})
    uid = _add(h, "meta-upd", user=user)
    s = h.Factory()
    try:
        row = s.get(EndUser, uid)
        row.update_metadata({"theme": "light", "added": [1, 2]})
        s.commit()
    finally:
        s.close()
    kind, value = _stored(h, uid)
    assert kind == "object"
    assert value == {"theme": "light", "keep": 1, "added": [1, 2]}


def test_create_from_dict_stores_an_object(h):
    user = EndUser.create_from_dict({"username": "meta-dict", "password_hash": "x", "metadata": DOC})
    kind, value = _stored(h, _add(h, "meta-dict", user=user))
    assert kind == "object"
    assert value == DOC


def test_readers_return_the_stored_object(h):
    user = EndUser(tenant_id="t1", username="meta-read", password_hash="x")
    user.set_metadata(DOC)
    uid = _add(h, "meta-read", user=user)
    s = h.Factory()
    try:
        row = s.get(EndUser, uid)
        assert row.get_metadata() == DOC
        assert row.to_dict()["metadata"] == DOC
    finally:
        s.close()


def test_no_metadata_reads_as_an_empty_object(h):
    uid = _add(h, "meta-none")
    s = h.Factory()
    try:
        row = s.get(EndUser, uid)
        assert row.user_metadata is None
        assert row.get_metadata() == {}
        assert row.to_dict()["metadata"] == {}
    finally:
        s.close()
