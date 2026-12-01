# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator grants only permissions it holds itself (R2-rv2-5), on
every path a permission is handed out by in the Control Plane:

  * a role created, or permissions added to a role (removing is not
    granting: a role may keep what the editor does not hold);
  * a new administrator's role, named or the default one;
  * a role assigned to an administrator;
  * another administrator's password set (signing in as an administrator
    who holds more is the same escalation);
  * a service account's permissions, and a token issued without narrowing
    them.

`system:admin` holders grant anything. The built-in Admin role holds every
permission but `system:admin`, so the default role set is not affected.
"""

from __future__ import annotations

import uuid

import pytest

from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.database.models.admin import TenantAdmin, TenantRole, TenantRolePermission
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

USERS = "/v1/admin/users"
SA = "/v1/admin/service-accounts"
FULL_ROLE = "role-t1-admin"


@pytest.fixture()
def h():
    harness = build_admin_harness([create_service_account_router()], logger_name="grant-what-you-hold")
    yield harness
    harness.close()


def _role(h, permissions, name=None) -> str:
    """A custom role of t1 holding `permissions` (seeded directly)."""
    role_id = f"role-{uuid.uuid4().hex[:12]}"

    def seed(s):
        s.add(TenantRole(id=role_id, tenant_id="t1", name=name or role_id, description="", is_system=False))
        s.flush()
        for p in permissions:
            s.add(TenantRolePermission(id=f"perm-{uuid.uuid4().hex[:10]}", role_id=role_id, permission=p))

    h.seed(seed)
    return role_id


def _admin(h, role_id, username=None) -> str:
    username = username or f"adm-{uuid.uuid4().hex[:8]}"
    out = {}

    def seed(s):
        out["id"] = UnifiedAuthService().create_tenant_admin(
            username=username, email=f"{username}@t1.example", password=PASSWORD, tenant_id="t1",
            db=s, role_id=role_id,
        ).id

    h.seed(seed)
    return out["id"]


def _role_permissions(h, role_id):
    s = h.Factory()
    try:
        return sorted(p.permission for p in s.query(TenantRolePermission).filter_by(role_id=role_id))
    finally:
        s.close()


class TestRoles:
    def test_a_role_is_created_with_permissions_the_caller_holds_only(self, h):
        iam = h.limited_headers("t1", [Permission.ROLES_CREATE, Permission.ROLES_READ], username="iam_create")
        r = h.client.post(f"{USERS}/roles", headers=iam, json={
            "name": "wide", "permissions": ["roles:read", "admin:audit:read", "admin:mfa:reset"],
        })
        assert r.status_code == 403, r.text
        assert "admin:audit:read" in r.text and "admin:mfa:reset" in r.text and "roles:read" not in r.text
        r = h.client.post(f"{USERS}/roles", headers=iam, json={"name": "narrow", "permissions": ["roles:read"]})
        assert r.status_code == 200, r.text

    def test_permissions_are_added_to_a_role_only_when_the_caller_holds_them(self, h):
        role = _role(h, ["admin:audit:read", "roles:read"])
        iam = h.limited_headers("t1", [Permission.ROLES_UPDATE, Permission.ROLES_READ], username="iam_update")
        r = h.client.patch(f"{USERS}/roles/{role}", headers=iam, json={
            "permissions": ["admin:audit:read", "roles:read", "keyring:manage"],
        })
        assert r.status_code == 403, r.text
        assert "keyring:manage" in r.text
        assert _role_permissions(h, role) == ["admin:audit:read", "roles:read"]
        # Removing is not granting; what the role holds already may stay.
        r = h.client.patch(f"{USERS}/roles/{role}", headers=iam, json={"permissions": ["admin:audit:read"]})
        assert r.status_code == 200, r.text
        assert _role_permissions(h, role) == ["admin:audit:read"]
        # Neither is a rename.
        assert h.client.patch(f"{USERS}/roles/{role}", headers=iam, json={"name": "auditors"}).status_code == 200

    def test_the_full_admin_grants_anything_but_system_admin(self, h):
        r = h.client.post(f"{USERS}/roles", headers=h.headers("t1"), json={
            "name": "auditors", "permissions": ["admin:audit:read", "keyring:manage"],
        })
        assert r.status_code == 200, r.text


class TestAdministrators:
    def _create(self, h, headers, **extra):
        name = f"new-{uuid.uuid4().hex[:8]}"
        return h.client.post(f"{USERS}/tenant", headers=headers, json={
            "tenant_id": "t1", "username": name, "email": f"{name}@t1.example", "password": PASSWORD, **extra,
        })

    def test_a_new_administrator_gets_a_role_within_the_caller_only(self, h):
        iam = h.limited_headers("t1", [Permission.ADMIN_USER_CREATE, Permission.ADMIN_USER_READ], username="iam_new")
        r = self._create(h, iam, role_id=FULL_ROLE)
        assert r.status_code == 403, r.text
        # Naming no role is the default role (the full Admin role): refused too.
        r = self._create(h, iam)
        assert r.status_code == 403, r.text
        within = _role(h, ["admin:user:read"])
        r = self._create(h, iam, role_id=within)
        assert r.status_code == 201, r.text
        # The full admin may hand out the default role.
        assert self._create(h, h.headers("t1")).status_code == 201

    def test_a_role_is_assigned_within_the_caller_only(self, h):
        target = _admin(h, _role(h, ["admin:user:read"]))
        iam = h.limited_headers("t1", [Permission.ROLES_ASSIGN, Permission.ROLES_READ], username="iam_assign")
        r = h.client.patch(f"{USERS}/tenant/{target}/role", headers=iam, json={"role_id": FULL_ROLE})
        assert r.status_code == 403, r.text
        within = _role(h, ["roles:read"])
        r = h.client.patch(f"{USERS}/tenant/{target}/role", headers=iam, json={"role_id": within})
        assert r.status_code == 200, r.text

    def test_a_password_is_set_only_for_an_administrator_within_the_caller(self, h):
        iam = h.limited_headers(
            "t1", [Permission.ADMIN_USER_UPDATE, Permission.ADMIN_USER_READ], username="iam_password"
        )
        superior = _admin(h, FULL_ROLE)
        r = h.client.patch(f"{USERS}/tenant/{superior}", headers=iam, json={"password": "An0ther-Passw0rd!"})
        assert r.status_code == 403, r.text
        s = h.Factory()
        try:
            assert UnifiedAuthService()._verify_password(PASSWORD, s.get(TenantAdmin, superior).password_hash)
        finally:
            s.close()
        within = _admin(h, _role(h, ["admin:user:read"]))
        r = h.client.patch(f"{USERS}/tenant/{within}", headers=iam, json={"password": "An0ther-Passw0rd!"})
        assert r.status_code == 200, r.text
        # The rest of the account is not a grant: the superior's name may change.
        r = h.client.patch(f"{USERS}/tenant/{superior}", headers=iam, json={"full_name": "Renamed"})
        assert r.status_code == 200, r.text


class TestServiceAccounts:
    def test_a_token_without_narrowing_carries_only_what_the_caller_holds(self, h):
        r = h.client.post(SA, headers=h.headers("t1"), json={
            "name": "audit-bot", "permissions": ["admin:audit:read", "service_account:read"],
        })
        assert r.status_code == 201, r.text
        account = r.json()["id"]
        manager = h.limited_headers(
            "t1", [Permission.SERVICE_ACCOUNT_MANAGE, Permission.SERVICE_ACCOUNT_READ], username="sa_issuer"
        )
        r = h.client.post(f"{SA}/{account}/tokens", headers=manager, json={"name": "all"})
        assert r.status_code == 403, r.text
        assert r.json()["detail"]["code"] == "permission_beyond_caller"
        assert r.json()["detail"]["permissions"] == ["admin:audit:read"]
        r = h.client.post(
            f"{SA}/{account}/tokens", headers=manager, json={"name": "narrow", "permissions": ["service_account:read"]}
        )
        assert r.status_code == 201, r.text
        # The full admin issues the whole account's token.
        assert h.client.post(f"{SA}/{account}/tokens", headers=h.headers("t1"), json={"name": "all"}).status_code == 201
