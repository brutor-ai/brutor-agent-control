# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant administrator the control plane deactivates, deletes, re-roles or
signs out stops at every gateway replica on its next request.

The defect: deactivating a tenant administrator (`PATCH
/v1/admin/users/tenant/{id}` with `is_active: false`, or the soft `DELETE`)
left its sessions live and told the gateways nothing. The gateway's session
check read only the session row, so the administrator's token kept working
there until the session expired (up to 8 hours).

Now every change of an administrator's standing ends the sessions it must
end and publishes `administrator` (the administrator's id and tenant) on
the invalidation channel; each gateway replica drops its cached answers for
that administrator (`core-gateway/tests/integration/admin_deactivation_replicas.rs`
proves the gateway side on two replicas and one Redis). A refused change
publishes nothing.
"""

from __future__ import annotations

import json

import pytest

from app.api.v1.endpoints.admin.mfa import create_me_router
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.database.models.admin import TenantAdmin, TenantAdminSession, TenantRole
from app.services.cache_invalidation import INVALIDATION_ADMINISTRATOR, INVALIDATION_CHANNEL
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness, throwaway_pg_database

LOGIN = "/v1/admin/users/tenant/login"
ADMINS = "/v1/admin/users/tenant"
ME = "/v1/admin/users/me"


class _Redis:
    """Records what the control plane publishes to the gateways."""

    def __init__(self):
        self.published = []

    async def publish(self, channel, message):
        self.published.append((channel, json.loads(message)))
        return 1


@pytest.fixture()
def h():
    for url in throwaway_pg_database("fx_admin_change_gateways"):
        harness = build_admin_harness([create_me_router()], logger_name="admin-change", database_url=url)
        harness.app.state.redis = _Redis()
        yield harness
        harness.close()


_n = {"i": 0}


def _signed_in_admin(h, tenant: str = "t1"):
    """A full-permission administrator of `tenant`, signed in: (id, headers)."""
    _n["i"] += 1
    username = f"target_{tenant}_{_n['i']}"
    s = h.Factory()
    try:
        role = s.query(TenantRole).filter(TenantRole.id == f"role-{tenant}-admin").one()
        UnifiedAuthService().create_tenant_admin(
            username=username, email=f"{username}@{tenant}.example", password=PASSWORD,
            tenant_id=tenant, db=s, role_id=role.id,
        )
        s.commit()
        admin_id = s.query(TenantAdmin).filter(TenantAdmin.username == username).one().id
    finally:
        s.close()
    r = h.client.post(LOGIN, json={"username": username, "password": PASSWORD, "tenant_id": tenant})
    assert r.status_code == 200, r.text
    return admin_id, {"Authorization": f"Bearer {r.json()['access_token']}"}


def _live_sessions(h, admin_id: str) -> int:
    s = h.Factory()
    try:
        return s.query(TenantAdminSession).filter(
            TenantAdminSession.admin_id == admin_id, TenantAdminSession.is_active.is_(True)
        ).count()
    finally:
        s.close()


def _told(h):
    """The `administrator` messages published since the last call, as
    (tenant, id) pairs; the record is cleared."""
    redis = h.app.state.redis
    out = [
        (m["tenant_id"], m["id"])
        for channel, m in redis.published
        if channel == INVALIDATION_CHANNEL and m["type"] == INVALIDATION_ADMINISTRATOR
    ]
    redis.published.clear()
    return out


def test_the_wire_type_is_the_gateways():
    assert INVALIDATION_ADMINISTRATOR == "administrator"


def test_deactivation_ends_the_sessions_and_tells_every_gateway(h):
    target, target_headers = _signed_in_admin(h)
    assert _live_sessions(h, target) == 1
    _told(h)
    r = h.client.patch(f"{ADMINS}/{target}", json={"is_active": False}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _live_sessions(h, target) == 0
    assert _told(h) == [("t1", target)]
    assert h.client.get(ME, headers=target_headers).status_code == 401


def test_reactivation_tells_every_gateway_and_revives_no_session(h):
    target, target_headers = _signed_in_admin(h)
    h.client.patch(f"{ADMINS}/{target}", json={"is_active": False}, headers=h.headers("t1"))
    _told(h)
    r = h.client.patch(f"{ADMINS}/{target}", json={"is_active": True}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _told(h) == [("t1", target)]
    assert _live_sessions(h, target) == 0
    assert h.client.get(ME, headers=target_headers).status_code == 401


def test_an_edit_that_changes_no_standing_tells_no_gateway(h):
    target, _ = _signed_in_admin(h)
    _told(h)
    r = h.client.patch(f"{ADMINS}/{target}", json={"full_name": "Renamed"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _told(h) == []
    assert _live_sessions(h, target) == 1


def test_a_password_set_by_another_tells_every_gateway(h):
    target, target_headers = _signed_in_admin(h)
    _told(h)
    r = h.client.patch(f"{ADMINS}/{target}", json={"password": "Another-pass-9!"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _live_sessions(h, target) == 0
    assert _told(h) == [("t1", target)]
    assert h.client.get(ME, headers=target_headers).status_code == 401


def test_deletion_ends_the_sessions_and_tells_every_gateway(h):
    target, target_headers = _signed_in_admin(h)
    _told(h)
    r = h.client.delete(f"{ADMINS}/{target}", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _live_sessions(h, target) == 0
    assert _told(h) == [("t1", target)]
    assert h.client.get(ME, headers=target_headers).status_code == 401


def test_a_new_role_tells_every_gateway(h):
    target, _ = _signed_in_admin(h)
    s = h.Factory()
    try:
        s.add(TenantRole(id="role-t1-other", tenant_id="t1", name="Other", is_system=False))
        s.commit()
    finally:
        s.close()
    _told(h)
    r = h.client.patch(f"{ADMINS}/{target}/role", json={"role_id": "role-t1-other"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _told(h) == [("t1", target)]


def test_a_revoked_session_tells_every_gateway(h):
    target, target_headers = _signed_in_admin(h)
    s = h.Factory()
    try:
        session_id = s.query(TenantAdminSession.id).filter(TenantAdminSession.admin_id == target).scalar()
    finally:
        s.close()
    _told(h)
    r = h.client.post(f"{ADMINS}/sessions/{session_id}/revoke", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert _told(h) == [("t1", target)]
    assert h.client.get(ME, headers=target_headers).status_code == 401


def test_signing_out_tells_every_gateway(h):
    target, target_headers = _signed_in_admin(h)
    _told(h)
    r = h.client.post("/v1/admin/users/logout", headers=target_headers)
    assert r.status_code == 200, r.text
    assert _told(h) == [("t1", target)]


def test_a_refused_change_tells_no_gateway(h):
    target, _ = _signed_in_admin(h)
    other_tenant, _ = _signed_in_admin(h, "t2")
    _told(h)
    # Another tenant's administrator: answered as one that does not exist.
    r = h.client.patch(f"{ADMINS}/{other_tenant}", json={"is_active": False}, headers=h.headers("t1"))
    assert r.status_code == 404, r.text
    # One's own account.
    me = h.client.get(ME, headers=h.headers("t1")).json()["id"]
    r = h.client.patch(f"{ADMINS}/{me}", json={"is_active": False}, headers=h.headers("t1"))
    assert r.status_code == 403, r.text
    assert _told(h) == []
    assert _live_sessions(h, other_tenant) == 1 and _live_sessions(h, target) == 1
