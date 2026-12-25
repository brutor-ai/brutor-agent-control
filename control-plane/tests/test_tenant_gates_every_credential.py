# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's suspension, trial end and maintenance mode hold whoever acts for it.

The two gates ask which tenant a request is for (`TenantMiddleware`), and read
it from the credential. A session token names its tenant; a CLI session
(`bcs_`) and a service account's token (`bsa_`) are opaque, and were passed
over: the gates looked at the tenant in `X-Tenant-ID`, or at the default one,
so a suspended tenant's automation went on changing it. Each test asks a route
with each of the three credentials of tenant `t1`, through the two
middlewares in the application's order; `t2` is the default tenant.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import app.middleware.tenant as tenant_middleware
from app.api.v1.endpoints.admin.semantic_policies import create_semantic_policies_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.composition.principals import PRINCIPALS
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.tenant import Tenant
from app.middleware.maintenance import MaintenanceMiddleware
from app.middleware.tenant import TenantMiddleware
from app.services import auth_read_model
from tests import app_factory, cli_session_harness

ACCOUNTS = "/v1/admin/service-accounts"
POLICIES = "/v1/admin/semantic-policies"
CURRENT = "/v1/admin/tenants/current"
PERMISSIONS = (Permission.SEMANTIC_POLICY_READ, Permission.SEMANTIC_POLICY_WRITE, Permission.GATEWAY_CONFIG_UPDATE)
CREDENTIALS = ("console session", "cli session", "service account")


@pytest.fixture()
def h(monkeypatch):
    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("tenant_gates"):
        yield from _gated(monkeypatch, url)


def _gated(monkeypatch, url):
    log = BrutorLogger("gates")
    harness = cli_session_harness.build(
        monkeypatch, [create_tenant_settings_router(log), create_semantic_policies_router(log)], database_url=url)
    harness.seed(lambda s: setattr(s.get(Tenant, "t2"), "is_default", True))

    def sessions():
        yield harness.Factory()

    monkeypatch.setattr(tenant_middleware, "get_db", sessions)
    # Around the application, not in it: the credentials are made without them.
    harness.gated = TestClient(TenantMiddleware(
        MaintenanceMiddleware(harness.app, cache_ttl_secs=0, db_factory=harness.Factory)))
    auth_read_model.clear_all()
    yield harness
    auth_read_model.clear_all()
    harness.close()


@pytest.fixture()
def callers(h) -> dict:
    """The headers of each credential of t1, with the permissions the routes below ask."""
    console = h.headers("t1")
    account = h.client.post(ACCOUNTS, headers=console, json={
        "name": "bot", "permissions": [p.value for p in PERMISSIONS]})
    assert account.status_code == 201, account.text
    token = h.client.post(f"{ACCOUNTS}/{account.json()['id']}/tokens", headers=console, json={"name": "ci"})
    assert token.status_code == 201, token.text
    return {
        "console session": console,
        "cli session": cli_session_harness.cli_headers(h),
        "service account": cli_session_harness.bearer(token.json()["token"]),
    }


def _set(h, tenant: str, **columns) -> None:
    def change(s):
        for column, value in columns.items():
            setattr(s.get(Tenant, tenant), column, value)

    h.seed(change)


def _create(h, headers, name="made", **extra):
    return h.gated.post(POLICIES, json={"name": name, "constraint_text": "x"}, headers={**headers, **extra})


UNUSABLE = {
    "suspended": {"suspended": True, "suspension_reason": "unpaid"},
    "inactive": {"is_active": False},
    "trial ended": {"is_trial": True, "trial_ends_at": datetime(2026, 1, 1, tzinfo=timezone.utc)},
}


@pytest.mark.parametrize("why", list(UNUSABLE))
@pytest.mark.parametrize("credential", CREDENTIALS)
def test_an_unusable_tenant_is_refused_to_every_credential(h, callers, credential, why):
    if why == "trial ended" and app_factory.edition_under_test() != app_factory.ENTERPRISE:
        pytest.skip("the Community Edition has no trial")
    headers = callers[credential]
    assert h.gated.get(POLICIES, headers=headers).status_code == 200
    _set(h, "t1", **UNUSABLE[why])
    refusal = 402 if why == "trial ended" else 403
    # Neither no header nor another tenant's name in it helps.
    for extra in ({}, {"X-Tenant-ID": "t2"}):
        assert h.gated.get(POLICIES, headers={**headers, **extra}).status_code == refusal
        assert _create(h, headers, **extra).status_code == refusal


@pytest.mark.parametrize("credential", CREDENTIALS)
def test_the_tenants_own_maintenance_mode_holds(h, callers, credential):
    headers = callers[credential]
    _set(h, "t1", maintenance_mode="read_only")
    assert h.gated.get(POLICIES, headers=headers).status_code == 200
    assert _create(h, headers).status_code == 503
    assert _create(h, headers, **{"X-Tenant-ID": "t2"}).status_code == 503
    _set(h, "t1", maintenance_mode="paused")
    assert h.gated.get(POLICIES, headers=headers).status_code == 503


@pytest.mark.parametrize("state", [{"maintenance_mode": "paused"}, {"suspended": True}])
@pytest.mark.parametrize("credential", CREDENTIALS)
def test_another_tenants_state_holds_nobody_back(h, callers, credential, state):
    """The default tenant's, for a caller that names none; the header's, for one that names it."""
    _set(h, "t2", **state)
    for extra in ({}, {"X-Tenant-ID": "t2"}):
        assert h.gated.get(POLICIES, headers={**callers[credential], **extra}).status_code == 200


@pytest.mark.parametrize("credential", CREDENTIALS)
def test_a_suspended_tenant_does_not_change_its_own_settings(h, callers, credential):
    """The routes under /v1/admin/tenants were outside both gates, the
    tenant's own among them."""
    headers = callers[credential]
    assert h.gated.get(CURRENT, headers=headers).status_code in (200, 403)
    _set(h, "t1", suspended=True)
    assert h.gated.get(CURRENT, headers=headers).status_code == 403
    r = h.gated.patch(CURRENT, json={"display_name": "Changed"}, headers=headers)
    assert r.status_code == 403 and "suspended" in r.text, r.text


def test_a_token_nobody_issued_names_no_tenant(h):
    for token in ("bsa_nobody", "bcs_nobody"):
        r = h.gated.get(POLICIES, headers={**cli_session_harness.bearer(token), "X-Tenant-ID": "t1"})
        assert r.status_code == 401, r.text


def test_every_opaque_credential_names_its_tenant():
    """A principal added with an opaque token states how its tenant is read,
    or the gates would pass it over again."""
    for spec in PRINCIPALS.specs():
        assert (spec.bearer_prefix is None) == (spec.bearer_tenant is None), spec.name


@pytest.mark.skipif(app_factory.edition_under_test() != app_factory.ENTERPRISE, reason="no system administrator")
def test_the_system_administrator_manages_tenants_whatever_the_default_tenants_state(h):
    headers = h.sys_headers()
    _set(h, "t2", suspended=True)
    r = h.gated.get(CURRENT, headers=headers)
    assert r.status_code == 200, r.text
