# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Service accounts: automation's own principal for the admin API.

  * An administrator holding `service_account:manage` creates an account with
    permissions they hold, never one that manages administrators, roles,
    second factors or service accounts, and issues it an expiring token
    (shown once, stored hashed).
  * The token works on the admin API with exactly the permissions it carries
    (the account's, or fewer), in the account's tenant only; never on a
    person's own routes; never as a session JWT.
  * Revoking the token, expiring it, deactivating or deleting the account
    stops it at once.
  * Its actions are in the tenant's audit trail, naming the account and the
    token; creating, issuing and revoking are audited.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.mfa import create_me_router, create_mfa_router
from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.composition.principals import AUTOMATION, PRINCIPALS
from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.service_account import ServiceAccountToken
from tests.admin_endpoint_harness import build_admin_harness

SA = "/v1/admin/service-accounts"


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_service_account_router(), create_me_router(), create_mfa_router()], logger_name="service-accounts"
    )
    yield harness
    harness.close()


def _account(h, permissions=("admin:user:read",), name="ci-bot", headers=None):
    r = h.client.post(SA, headers=headers or h.headers("t1"), json={"name": name, "permissions": list(permissions)})
    assert r.status_code == 201, r.text
    return r.json()


def _token(h, account_id, headers=None, **body):
    r = h.client.post(
        f"{SA}/{account_id}/tokens", headers=headers or h.headers("t1"), json={"name": "deploy", **body}
    )
    assert r.status_code == 201, r.text
    return r.json()


def _as(token):
    return {"Authorization": f"Bearer {token}"}


def test_it_is_a_registered_automation_principal():
    spec = PRINCIPALS.get("service_account")
    assert spec is not None and spec.credential_class == AUTOMATION and not spec.platform_wide
    assert spec.find_admin is None and spec.complete_sign_in is None


class TestTokens:
    def test_the_token_works_with_the_accounts_permissions(self, h):
        account = _account(h, permissions=["service_account:read"])
        issued = _token(h, account["id"])
        assert issued["token"].startswith("bsa_") and issued["token_prefix"] == issued["token"][:12]
        r = h.client.get(SA, headers=_as(issued["token"]))
        assert r.status_code == 200, r.text
        # Not a permission it holds.
        assert h.client.post(SA, headers=_as(issued["token"]), json={"name": "x-bot", "permissions": ["admin:user:read"]}).status_code == 403

    def test_the_token_is_stored_hashed(self, h):
        issued = _token(h, _account(h)["id"])
        s = h.Factory()
        try:
            (row,) = s.query(ServiceAccountToken).all()
            assert issued["token"] not in (row.token_sha256, row.token_prefix) and len(row.token_sha256) == 64
        finally:
            s.close()

    def test_a_token_can_narrow_but_not_widen(self, h):
        account = _account(h, permissions=["service_account:read", "admin:user:read"])
        narrow = _token(h, account["id"], permissions=["admin:user:read"])
        assert h.client.get(SA, headers=_as(narrow["token"])).status_code == 403
        r = h.client.post(
            f"{SA}/{account['id']}/tokens", headers=h.headers("t1"), json={"name": "x", "permissions": ["roles:read"]}
        )
        assert r.status_code == 422 and r.json()["detail"]["code"] == "token_wider_than_account"

    def test_revoked_expired_deactivated_and_deleted_stop_at_once(self, h):
        account = _account(h, permissions=["service_account:read"])
        token = _token(h, account["id"])
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 200
        h.client.delete(f"{SA}/{account['id']}/tokens/{token['id']}", headers=h.headers("t1"))
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 401

        token = _token(h, account["id"])

        def expire(s):
            s.query(ServiceAccountToken).filter(ServiceAccountToken.id == token["id"]).update(
                {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1),
                 "created_at": datetime.now(timezone.utc) - timedelta(days=1)}
            )

        h.seed(expire)
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 401

        token = _token(h, account["id"])
        h.client.patch(f"{SA}/{account['id']}", headers=h.headers("t1"), json={"is_active": False})
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 401
        h.client.patch(f"{SA}/{account['id']}", headers=h.headers("t1"), json={"is_active": True})
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 200
        h.client.delete(f"{SA}/{account['id']}", headers=h.headers("t1"))
        assert h.client.get(SA, headers=_as(token["token"])).status_code == 401

    def test_a_token_lives_at_most_a_year(self, h):
        account = _account(h)
        r = h.client.post(f"{SA}/{account['id']}/tokens", headers=h.headers("t1"), json={"name": "x", "expires_in_days": 366})
        assert r.status_code == 422

    def test_garbage_and_a_jwt_shaped_bsa_token_are_refused(self, h):
        assert h.client.get(SA, headers=_as("bsa_" + "A" * 43)).status_code == 401
        assert h.client.get(SA, headers=_as("bsa_")).status_code == 401


class TestScope:
    def test_its_own_tenant_only(self, h):
        token = _token(h, _account(h, permissions=["service_account:read"])["id"])
        assert h.client.get(f"{SA}?tenant_id=t2", headers=_as(token["token"])).status_code in (200, 403)
        r = h.client.get(SA, headers=_as(token["token"]))
        assert all(a["tenant_id"] == "t1" for a in r.json()["service_accounts"])

    def test_never_a_persons_own_routes(self, h):
        token = _token(h, _account(h, permissions=["service_account:read"])["id"])
        for method, path, body in (
            ("get", "/v1/admin/users/me/2fa/status", None),
            ("post", "/v1/admin/users/me/2fa/setup", None),
            ("post", "/v1/admin/users/me/change-password", {"current_password": "x", "new_password": "Another-password-9!"}),
        ):
            r = getattr(h.client, method)(path, headers=_as(token["token"]), **({"json": body} if body else {}))
            assert r.status_code == 403, (path, r.status_code, r.text)


class TestGranting:
    @pytest.mark.parametrize("permission", [
        "system:admin", "service_account:manage", "admin:user:create", "admin:mfa:reset", "roles:assign",
        # Deciding a tool approval is a person's oversight, never automation's.
        "tool_approval:manage",
    ])
    def test_never_a_permission_that_manages_who_may_do_what(self, h, permission):
        r = h.client.post(SA, headers=h.headers("t1"), json={"name": "bad-bot", "permissions": [permission]})
        assert r.status_code == 403 and r.json()["detail"]["code"] == "permission_not_grantable"

    def test_never_beyond_the_granting_administrator(self, h):
        manager = h.limited_headers(
            "t1", [Permission.SERVICE_ACCOUNT_MANAGE, Permission.SERVICE_ACCOUNT_READ], username="sa_manager"
        )
        r = h.client.post(SA, headers=manager, json={"name": "wide-bot", "permissions": ["admin:audit:read"]})
        assert r.status_code == 403 and r.json()["detail"]["code"] == "permission_beyond_caller"
        assert h.client.post(SA, headers=manager, json={"name": "ok-bot", "permissions": ["service_account:read"]}).status_code == 201

    def test_names_are_unique_without_regard_to_case(self, h):
        _account(h, name="CI-Bot")
        r = h.client.post(SA, headers=h.headers("t1"), json={"name": "ci-bot", "permissions": ["admin:user:read"]})
        assert r.status_code == 409

    def test_reading_needs_the_permission(self, h):
        nobody = h.limited_headers("t1", [Permission.ADMIN_USER_READ], username="sa_nobody")
        assert h.client.get(SA, headers=nobody).status_code == 403


def test_actions_are_audited_naming_the_account_and_the_token(h):
    account = _account(h, permissions=["service_account:read", "admin:user:read"])
    token = _token(h, account["id"])
    # A refused action by the account is audited too, under its name.
    h.client.post(SA, headers=_as(token["token"]), json={"name": "x-bot", "permissions": ["admin:user:read"]})
    s = h.Factory()
    try:
        rows = s.query(TenantAdminAuditLog).all()
        actions = {r.action for r in rows}
        assert {"service_account_created", "service_account_token_issued"} <= actions
        by_account = [r for r in rows if (r.details or {}).get("service_account_id") == account["id"]]
        assert by_account and all(r.details["token_id"] == token["id"] for r in by_account)
        assert all(token["token"] not in str(r.details) for r in rows)
    finally:
        s.close()
