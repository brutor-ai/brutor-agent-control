# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The maintenance gate when the tenant's mode cannot be read.

A failed read never lets a write through as if maintenance were off. The
gate answers with the last mode it read for the tenant (however old); with
none, the mode is unknown: reads pass, writes are refused with `503`
(`maintenance_mode_unknown`) until a read succeeds. A mode value the gate
does not know is unknown in the same way.
"""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx
import pytest
from fastapi import FastAPI
from starlette.middleware.base import BaseHTTPMiddleware

from app.middleware.maintenance import (
    MAINTENANCE_UNKNOWN_CODE,
    MODE_DRAIN,
    MODE_OFF,
    MODE_PAUSED,
    MODE_READ_ONLY,
    MODE_UNKNOWN,
    MaintenanceMiddleware,
)

TENANT = "tenant-mode-unknown"


class _Db:
    """What the tenants table answers: a mode, or a failure."""

    def __init__(self) -> None:
        self.mode: Optional[str] = MODE_OFF
        self.down = False
        self.reads = 0

    def session(self):
        db = self

        class _Query:
            def filter(self, *_a, **_k):
                return self

            def first(self):
                db.reads += 1
                if db.down:
                    raise RuntimeError("connection refused")
                return (db.mode, 7)

        class _Session:
            def query(self, *_a):
                return _Query()

        return _Session()


def _client(db: _Db, ttl: float = 0.0):
    app = FastAPI()
    gate = {"mw": None}

    class _Capture(MaintenanceMiddleware):
        def __init__(self, app_, **kw):
            super().__init__(app_, **kw)
            gate["mw"] = self

    app.add_middleware(_Capture, cache_ttl_secs=ttl, db_factory=db.session)

    class _Tenant(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            request.state.tenant_id = TENANT
            return await call_next(request)

    app.add_middleware(_Tenant)

    @app.get("/v1/admin/things")
    async def read() -> dict:
        return {"ok": True}

    @app.post("/v1/admin/things")
    async def write() -> dict:
        return {"ok": True}

    @app.delete("/v1/admin/things")
    async def delete() -> dict:
        return {"ok": True}

    @app.patch("/v1/admin/system/maintenance")
    async def toggle() -> dict:
        return {"ok": True}

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t"), gate


def _run(coro):
    return asyncio.run(coro)


async def _calls(db: _Db, steps, ttl: float = 0.0):
    client, _ = _client(db, ttl)
    out = []
    async with client:
        for method, path, before in steps:
            if before:
                before()
            out.append(await client.request(method, path))
    return out


def test_no_mode_ever_read_refuses_writes_and_serves_reads():
    db = _Db()
    db.down = True
    get, post, delete = _run(_calls(db, [
        ("GET", "/v1/admin/things", None),
        ("POST", "/v1/admin/things", None),
        ("DELETE", "/v1/admin/things", None),
    ]))
    assert get.status_code == 200
    for refused in (post, delete):
        assert refused.status_code == 503
        body = refused.json()["detail"]
        assert body["code"] == MAINTENANCE_UNKNOWN_CODE
        assert body["mode"] == MODE_UNKNOWN
        assert refused.headers["X-Brutor-Maintenance-Mode"] == MODE_UNKNOWN
        assert int(refused.headers["Retry-After"]) > 0
        # The refusal says nothing of the failure itself.
        assert "connection refused" not in refused.text


def test_last_read_mode_answers_while_the_database_is_down():
    db = _Db()
    db.mode = MODE_READ_ONLY

    def fail():
        db.down = True

    first, get, post = _run(_calls(db, [
        ("POST", "/v1/admin/things", None),
        ("GET", "/v1/admin/things", fail),
        ("POST", "/v1/admin/things", None),
    ]))
    assert first.status_code == 503 and first.json()["detail"]["mode"] == MODE_READ_ONLY
    assert get.status_code == 200
    # The cached read_only still holds: the write is refused as read_only,
    # never let through as off.
    assert post.status_code == 503 and post.json()["detail"]["mode"] == MODE_READ_ONLY


def test_paused_survives_a_database_outage():
    db = _Db()
    db.mode = MODE_PAUSED

    def fail():
        db.down = True

    first, get = _run(_calls(db, [
        ("GET", "/v1/admin/things", None),
        ("GET", "/v1/admin/things", fail),
    ]))
    assert first.status_code == 503 and get.status_code == 503
    assert get.json()["detail"]["mode"] == MODE_PAUSED


def test_off_read_before_the_outage_keeps_writes_open():
    db = _Db()

    def fail():
        db.down = True

    ok, during = _run(_calls(db, [
        ("POST", "/v1/admin/things", None),
        ("POST", "/v1/admin/things", fail),
    ]))
    assert ok.status_code == 200 and during.status_code == 200


def test_reads_resume_normal_behaviour_once_the_database_answers():
    db = _Db()
    db.down = True

    def recover():
        db.down = False

    refused, accepted = _run(_calls(db, [
        ("POST", "/v1/admin/things", None),
        ("POST", "/v1/admin/things", recover),
    ]))
    assert refused.status_code == 503 and accepted.status_code == 200


def test_invalidated_entry_is_not_a_last_known_mode():
    """A dropped entry is known to be out of date: a failure right after it
    is unknown, not the mode that was dropped."""
    db = _Db()

    async def scenario():
        client, gate = _client(db)
        async with client:
            assert (await client.post("/v1/admin/things")).status_code == 200
            gate["mw"].invalidate(TENANT)
            db.down = True
            return await client.post("/v1/admin/things")

    resp = _run(scenario())
    assert resp.status_code == 503 and resp.json()["detail"]["code"] == MAINTENANCE_UNKNOWN_CODE


@pytest.mark.parametrize("stored", ["readonly", "PAUSED", "", "maintenance"])
def test_a_mode_value_outside_the_set_is_unknown(stored):
    db = _Db()
    db.mode = stored or None
    get, post = _run(_calls(db, [
        ("GET", "/v1/admin/things", None),
        ("POST", "/v1/admin/things", None),
    ]))
    if not stored:
        # NULL/empty is the column's "never set": off.
        assert post.status_code == 200
        return
    assert get.status_code == 200
    assert post.status_code == 503 and post.json()["detail"]["code"] == MAINTENANCE_UNKNOWN_CODE


def test_the_maintenance_endpoint_stays_reachable_when_the_mode_is_unknown():
    db = _Db()
    db.down = True
    (resp,) = _run(_calls(db, [("PATCH", "/v1/admin/system/maintenance", None)]))
    assert resp.status_code == 200


def test_fresh_cache_entry_is_served_without_a_read():
    db = _Db()
    _run(_calls(db, [("GET", "/v1/admin/things", None)] * 3, ttl=60.0))
    assert db.reads == 1


def test_drain_cached_before_the_outage_still_refuses_writes_and_closes():
    db = _Db()
    db.mode = MODE_DRAIN

    def fail():
        db.down = True

    _, get, post = _run(_calls(db, [
        ("GET", "/v1/admin/things", None),
        ("GET", "/v1/admin/things", fail),
        ("POST", "/v1/admin/things", None),
    ]))
    assert get.status_code == 200 and get.headers.get("Connection") == "close"
    assert post.status_code == 503 and post.json()["detail"]["mode"] == MODE_DRAIN
