# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The platform's own key is a row of the default tenant and serves every tenant.

Beside a system administrator the default tenant's administrator can neither
change nor see it. The operator of the installation is refused what stops it
by accident, and can always replace it (after a leak, say): the whole path is
walked here, in both editions and as the operator each has, in every order and
with a start between any two steps. A key is its value: a start knows it by its
hash, a revoked value never comes back, and revoking one row of it ends it.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import threading

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.api.v1.endpoints.admin.system_ops import create_system_ops_router
from app.core.logging_system import BrutorLogger
from app.database import _seed_system_health_check_key
from app.database.models.api_key import APIKey
from app.services.secret_preflight import _check_health_check_api_key
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests import app_factory
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

KEYS = "/v1/admin/resource-groups/api-keys"
SESSIONS = "/v1/admin/system/sessions"
OLD, NEW = "sk_brutor_api_" + "o" * 40, "sk_brutor_api_" + "n" * 40
LOG = BrutorLogger("platform-key")
ENTERPRISE = app_factory.edition_under_test() == app_factory.ENTERPRISE


def _start(h, monkeypatch, key: str) -> None:
    """What a start does with the configured key. t1 stands for the default tenant."""
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", key)
    h.seed(lambda s: _seed_system_health_check_key(s, "t1", LOG))


def _rows(h) -> dict:
    with h.Factory() as s:
        return {row.key_hash: row for row in s.query(APIKey).filter(APIKey.tenant_id == "t1")}


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


@pytest.fixture()
def h(monkeypatch):
    for url in throwaway_pg_database("platform_key"):
        harness = build_admin_harness([
            create_resource_groups_router(UsageLimitEnforcer(logger=LOG), LOG), create_system_ops_router(LOG)],
            database_url=url)
        # The operation log stores the caller's address: Postgres takes a real one only.
        harness.client = TestClient(harness.app, client=("127.0.0.1", 50000))
        _start(harness, monkeypatch, OLD)
        yield harness
        harness.close()


def _operator(h) -> tuple:
    return (h.sys_headers(), "?tenant_id=t1") if ENTERPRISE else (h.headers("t1"), "")


def _changes(key_id: str) -> list:
    return [
        ("PATCH", f"{KEYS}/{key_id}", {"name": "x"}),
        ("PATCH", f"{KEYS}/{key_id}", {"enabled": False}),
        ("POST", f"{KEYS}/{key_id}/disable", None),
        ("POST", f"{KEYS}/{key_id}/revoke", {"reason": "probe"}),
        ("POST", f"{SESSIONS}/revoke", {"kind": "api_key", "id": key_id}),
    ]


@pytest.mark.skipif(not ENTERPRISE, reason="an installation without a system administrator")
def test_beside_a_system_administrator_no_tenant_administrator_changes_it(h):
    key_id = _rows(h)[_hash(OLD)].id
    for method, path, body in _changes(key_id):
        r = h.client.request(method, path, json=body, headers=h.headers("t1"))
        assert r.status_code == 403 and r.json()["detail"]["code"] == "platform_service_key", f"{path}: {r.text}"
    row = _rows(h)[_hash(OLD)]
    assert row.enabled and not row.revoked and row.name == "system-health-check"
    listed = h.client.get(f"{SESSIONS}?kind=api_key", headers=h.headers("t1"))
    assert listed.status_code == 200 and listed.json()["total"] == 0, listed.text


@pytest.mark.parametrize("method,suffix,body", [
    ("PATCH", "", {"enabled": False}),
    ("PATCH", "", {"expires_at": "2030-01-01T00:00:00Z"}),
    ("PATCH", "", {"allowed_cidrs": ["10.0.0.0/8"]}),
    ("PATCH", "", {"agent_id": "agent-1"}),
    ("POST", "/disable", None),
])
def test_the_operator_does_not_stop_it_by_accident(h, method, suffix, body):
    headers, query = _operator(h)
    key_id = _rows(h)[_hash(OLD)].id
    r = h.client.request(method, f"{KEYS}/{key_id}{suffix}{query}", json=body, headers=headers)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "platform_service_key", r.text
    row = _rows(h)[_hash(OLD)]
    assert row.enabled and row.expires_at is None and not row.allowed_cidrs and row.agent_id is None


@pytest.mark.parametrize("revoke", ["key route", "sessions route"])
def test_the_operator_replaces_it_after_a_leak(h, monkeypatch, revoke):
    """The documented steps: set the new key, restart, revoke the old one."""
    headers, query = _operator(h)
    listed = h.client.get(f"{SESSIONS}?kind=api_key{query.replace('?', '&')}", headers=headers).json()["items"]
    (old,) = [k["id"] for k in listed]

    _start(h, monkeypatch, NEW)
    # Both work until the old one is revoked: nothing stops in between.
    rows = _rows(h)
    assert {k: (r.enabled, r.revoked, r.is_platform_service) for k, r in rows.items()} == {
        _hash(OLD): (True, False, True), _hash(NEW): (True, False, True)}
    # The list of keys tells them apart.
    assert rows[_hash(NEW)].name == "system-health-check"
    assert rows[_hash(OLD)].name.startswith("system-health-check (registered 20")

    r = _revoke(h, old, revoke)
    assert r.status_code in (200, 202), r.text
    _start(h, monkeypatch, NEW)  # the next start changes nothing
    rows = _rows(h)
    assert rows[_hash(OLD)].revoked and not rows[_hash(NEW)].revoked and rows[_hash(NEW)].enabled
    assert len(rows) == 2


def _revoke(h, key_id: str, route: str = "key route"):
    headers, query = _operator(h)
    if route == "key route":
        return h.client.post(f"{KEYS}/{key_id}/revoke{query}", json={"reason": "leaked"}, headers=headers)
    return h.client.post(f"{SESSIONS}/revoke{query}", json={"kind": "api_key", "id": key_id}, headers=headers)


def _values(h, key: str) -> list:
    with h.Factory() as s:
        return s.query(APIKey).filter(APIKey.key_hash == _hash(key)).order_by(APIKey.id).all()


def _opens(h, key: str) -> bool:
    """What the gateway asks (`services/auth.rs`): one row that stands is enough."""
    return any(row.enabled and not row.revoked for row in _values(h, key))


class _Log:
    def __init__(self):
        self.errors, self.infos = [], []

    def error(self, msg, **_):
        self.errors.append(msg)

    def info(self, msg, **_):
        self.infos.append(msg)


def _start_log(h) -> _Log:
    log = _Log()
    h.seed(lambda s: _check_health_check_api_key(s, log))
    return log


ORDERS = [
    order for steps in (("new key", "revoke"), ("rename", "new key", "revoke"))
    for order in itertools.permutations(steps)
]


@pytest.mark.parametrize("restarts", ["no restart between", "a restart after every step"])
@pytest.mark.parametrize("order", ORDERS, ids=" - ".join)
def test_every_order_ends_with_the_old_key_dead_and_the_new_one_working(h, monkeypatch, order, restarts):
    headers, query = _operator(h)
    (old,) = [row.id for row in _values(h, OLD)]
    configured = OLD
    for step in order:
        if step == "rename":
            h.client.patch(f"{KEYS}/{old}{query}", json={"name": "old one"}, headers=headers)
        elif step == "new key":
            configured = NEW
            _start(h, monkeypatch, configured)
        else:
            assert _revoke(h, old).status_code == 200
        if restarts.startswith("a restart"):
            _start(h, monkeypatch, configured)
        if "revoke" in order[: order.index(step) + 1]:
            assert not _opens(h, OLD), step
    assert not _opens(h, OLD) and _opens(h, NEW)
    assert len(_values(h, OLD)) == 1 and len(_values(h, NEW)) == 1
    (new,) = _values(h, NEW)
    assert new.name == "system-health-check" and new.is_platform_service and new.group_id is None
    assert _start_log(h).errors == []


def test_a_revoked_key_in_the_environment_is_not_registered_and_the_log_says_so(h, monkeypatch):
    (old,) = _values(h, OLD)
    assert _revoke(h, old.id).status_code == 200
    for _ in range(2):
        _start(h, monkeypatch, OLD)
    assert len(_values(h, OLD)) == 1 and not _opens(h, OLD)
    (line,) = _start_log(h).errors
    assert "was revoked" in line and old.id in line and "Set a new key in BRUTOR_GATEWAY_SERVICE_API_KEY" in line
    for never in ("down -v", "volume", "wipe", "delete", OLD):
        assert never not in line, line


def test_the_key_before_can_be_set_again_until_it_is_revoked(h, monkeypatch):
    """Back to the old key while it stands, or a replica that still has it: it
    works, no name changes hands, and the log says which one is in use."""
    _start(h, monkeypatch, NEW)
    names = {key: _values(h, key)[0].name for key in (OLD, NEW)}
    said = []
    monkeypatch.setattr(LOG, "warning", lambda msg, **k: said.append((msg, k["context"]["key_id"])))
    _start(h, monkeypatch, OLD)
    (old,), (new,) = _values(h, OLD), _values(h, NEW)
    assert {OLD: old.name, NEW: new.name} == names and new.name == "system-health-check"
    assert _opens(h, OLD) and _opens(h, NEW)
    assert _start_log(h).errors == []
    ((line, key_id),) = said
    assert "holds the earlier key" in line and key_id == old.id
    _start(h, monkeypatch, NEW)
    assert len(said) == 1


def _second_row(h, key: str, **change) -> None:
    """What a start of an earlier release could leave: the renamed key registered again."""
    with h.Factory() as s:
        s.add(APIKey(id="second-row", tenant_id="t1", name="system-health-check", key_hash=_hash(key),
                     key_prefix=key[:20], scope="global", is_platform_service=True, enabled=True,
                     revoked=False, created_by="system"))
        first = s.query(APIKey).filter(APIKey.key_hash == _hash(key), APIKey.id != "second-row").one()
        first.name = "old one"
        for field, value in change.items():
            setattr(first, field, value)
        s.commit()


@pytest.mark.parametrize("route", ["key route", "sessions route"])
@pytest.mark.parametrize("which", ["old one", "system-health-check"])
def test_of_two_rows_of_one_value_revoking_one_ends_the_key(h, route, which):
    _second_row(h, OLD)
    (target,) = [row.id for row in _values(h, OLD) if row.name == which]
    assert _revoke(h, target, route).status_code in (200, 202)
    rows = _values(h, OLD)
    assert len(rows) == 2 and all(r.revoked and not r.enabled and r.revoked_at and r.revoked_reason for r in rows)


def test_a_start_finishes_a_revocation_that_left_a_second_row_open(h, monkeypatch):
    _second_row(h, OLD, revoked=True, enabled=False)
    assert _opens(h, OLD)
    _start(h, monkeypatch, NEW)
    assert not _opens(h, OLD) and _opens(h, NEW)


def test_two_live_rows_of_the_configured_key_are_left_as_they_are(h, monkeypatch):
    _second_row(h, OLD)
    _start(h, monkeypatch, OLD)
    assert {(r.name, r.revoked) for r in _values(h, OLD)} == {("old one", False), ("system-health-check", False)}


def test_an_ordinary_key_is_never_made_the_platforms(h, monkeypatch):
    other = "sk_brutor_api_" + "x" * 40
    with h.Factory() as s:
        s.add(APIKey(id="ordinary", tenant_id="t1", name="mine", key_hash=_hash(other), key_prefix=other[:20],
                     scope="global", enabled=True, revoked=False, created_by="42"))
        s.commit()
    _start(h, monkeypatch, other)
    (row,) = _values(h, other)
    assert row.is_platform_service is False and row.name == "mine"
    (line,) = _start_log(h).errors
    assert "ordinary API key" in line and "ordinary" in line


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="row locks: needs Postgres (BRUTOR_PG_TESTS)")
@pytest.mark.parametrize("configured", [
    pytest.param([NEW] * 8, id="one new key"),
    pytest.param([OLD, NEW] * 4, id="a rollout: half still hold the old key"),
])
def test_replicas_that_start_together_register_one_row(h, monkeypatch, configured):
    """Without the start's advisory lock, which a dropped connection loses."""
    mine = threading.local()
    monkeypatch.setattr("app.constants.proxy.gateway_service_api_key", lambda: mine.key)
    together, failures = threading.Barrier(len(configured)), []

    def start(key: str) -> None:
        mine.key = key
        try:
            with h.Factory() as s:
                together.wait(20)
                _seed_system_health_check_key(s, "t1", LOG)
                s.commit()
        except Exception as e:  # noqa: BLE001 - reported below
            failures.append(e)

    threads = [threading.Thread(target=start, args=(key,)) for key in configured]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert failures == []
    assert len(_values(h, OLD)) == 1 and len(_values(h, NEW)) == 1
    assert _opens(h, OLD) and _opens(h, NEW)
