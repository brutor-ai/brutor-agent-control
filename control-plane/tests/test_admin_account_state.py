# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's account has one state that stops it: deactivated.

Wrong answers no longer lock an account (`app/core/admin_user/lockout.py`),
and nothing else ever set the old `is_locked` flag, so a lock was a state no
route could reach and a 423 code (`locked`) no answer could carry. It is
gone. Deactivation is the one way to stop an account: it is audited, it is
never one's own, it refuses every open session at once (a lock only stopped
new sign-ins), and reactivation undoes it.

What remains of "unlock" is what it also did: forgetting an account's failed
sign-ins, so its next sign-in needs no proof of work —
`DELETE /v1/admin/users/tenant/{admin_id}/failed-sign-ins`, audited.

Every administrator listed says whether it has a second factor
(`totp_enabled`) and how many failed sign-ins it has (`failed_sign_ins`).
"""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_me_router
from app.core import account_lock
from app.core.admin_user import lockout
from app.core.admin_user.permissions import Permission
from app.database.models.admin import SystemAdmin, TenantAdmin, TenantAdminAuditLog
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness, throwaway_pg_database

LOGIN = "/v1/admin/users/tenant/login"
WRONG = "Wrong-password-1!"


@pytest.fixture()
def h():
    for url in throwaway_pg_database("fx_auth_account_state"):
        harness = build_admin_harness([create_me_router()], logger_name="account-state", database_url=url)
        yield harness
        harness.close()


@pytest.fixture(autouse=True)
def _cheap_work(monkeypatch):
    monkeypatch.setattr(lockout, "POW_BASE_BITS", 8, raising=False)
    monkeypatch.setattr(lockout, "POW_MAX_BITS", 10, raising=False)


def _id(h, username="admin_t1"):
    s = h.Factory()
    try:
        return s.query(TenantAdmin).filter(TenantAdmin.username == username).one().id
    finally:
        s.close()


def test_there_is_no_lock_state():
    for model in (TenantAdmin, SystemAdmin):
        assert "is_locked" not in model.__table__.columns
    assert account_lock.REASONS == ("deactivated",)
    assert not hasattr(lockout, "currently_locked")


def test_the_unlock_routes_are_gone(h):
    paths = h.app.openapi()["paths"]
    assert not [p for p in paths if p.endswith("/unlock")]


def test_clearing_failed_sign_ins_lifts_the_proof_of_work_and_is_audited(h):
    admin_t2 = h.headers("t2")  # signed in before its account needs the work
    other = h.limited_headers("t2", [Permission.ADMIN_USER_UPDATE], username="helper_t2")
    for i in range(lockout.POW_THRESHOLD):
        TestClient(h.app, client=(f"192.0.2.{i + 1}", 1)).post(
            LOGIN, json={"username": "admin_t2", "password": WRONG, "tenant_id": "t2"}
        )
    fresh = TestClient(h.app, client=("198.51.100.9", 1))
    assert fresh.post(LOGIN, json={"username": "admin_t2", "password": PASSWORD, "tenant_id": "t2"}).status_code == 428
    target = _id(h, "admin_t2")
    listed = {a["username"]: a for a in h.client.get("/v1/admin/users/tenant", headers=admin_t2).json()["admins"]}
    assert listed["admin_t2"]["failed_sign_ins"] == lockout.POW_THRESHOLD

    r = h.client.delete(f"/v1/admin/users/tenant/{target}/failed-sign-ins", headers=other)
    assert r.status_code == 200, r.text
    assert r.json()["failed_sign_ins"] == 0
    assert fresh.post(LOGIN, json={"username": "admin_t2", "password": PASSWORD, "tenant_id": "t2"}).status_code == 200
    s = h.Factory()
    try:
        (row,) = s.query(TenantAdminAuditLog).filter(
            TenantAdminAuditLog.action == "tenant_admin_failed_sign_ins_cleared"
        ).all()
        assert row.resource_id == target and row.details["failed_sign_ins"] == lockout.POW_THRESHOLD
    finally:
        s.close()


def test_clearing_needs_the_permission_and_the_tenant(h):
    target = _id(h, "admin_t1")
    reader = h.limited_headers("t1", [Permission.ADMIN_USER_READ], username="reader_t1")
    assert h.client.delete(f"/v1/admin/users/tenant/{target}/failed-sign-ins", headers=reader).status_code == 403
    assert h.client.delete(f"/v1/admin/users/tenant/{target}/failed-sign-ins", headers=h.headers("t2")).status_code == 403


def test_the_list_says_who_has_a_second_factor(h):
    def enrol(s):
        s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").update({"totp_enabled": True})

    h.seed(enrol)
    listed = h.client.get("/v1/admin/users/tenant", headers=h.headers("t1")).json()["admins"]
    assert {a["username"]: a["totp_enabled"] for a in listed}["admin_t1"] is True
    assert all("is_locked" not in a for a in listed)


def test_deactivating_refuses_the_open_session_and_never_ones_own(h):
    helper = h.limited_headers("t1", [Permission.ADMIN_USER_UPDATE], username="deact_t1")
    me = _id(h, "deact_t1")
    r = h.client.patch(f"/v1/admin/users/tenant/{me}", headers=helper, json={"is_active": False})
    assert r.status_code == 403, r.text
    target_headers = h.headers("t1")
    r = h.client.patch(f"/v1/admin/users/tenant/{_id(h)}", headers=helper, json={"is_active": False})
    assert r.status_code == 200, r.text
    assert h.client.get("/v1/admin/users/me", headers=target_headers).status_code == 401
    r = h.client.patch(f"/v1/admin/users/tenant/{_id(h)}", headers=helper, json={"is_active": True})
    assert r.status_code == 200 and r.json()["is_active"] is True
