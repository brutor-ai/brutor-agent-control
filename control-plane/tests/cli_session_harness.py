# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Plumbing for the tests of CLI sessions, the device sign-in, step-up on
decisions and contract separation of duty.

The admin endpoint harness (`tests/admin_endpoint_harness.py`) with the
routers these touch, the Admin Console as a browser (an origin listed in
`BRUTOR_CORS_ORIGINS`, its session cookie and CSRF token), a CLI's sign-in,
a second factor enrolled with a clock the test moves, and the audit rows.
"""

from __future__ import annotations

import uuid
from typing import Dict, Iterable, List, Optional, Tuple

import pyotp
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_me_router
from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.api.v1.endpoints.auth.device import create_device_authorization_router
from app.api.v1.endpoints.auth.session import create_admin_session_router
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog, TenantRole, TenantRolePermission
from app.services.mfa import totp_service
from tests.admin_endpoint_harness import PASSWORD, AdminHarness, build_admin_harness

CONSOLE = "https://admin.suite.test"
LOGIN = "/v1/admin/users/tenant/login"
DEVICE = "/v1/admin/auth/device"
CLI_CLIENT = "brutor/0.12.0 (darwin-arm64; agent=claude-code)"


def build(monkeypatch, routers: Iterable = (), *, limited: bool = False,
          database_url: Optional[str] = None) -> AdminHarness:
    """The harness with the session, 2FA, device and service-account routes,
    and `routers`. Rate limits are lifted unless `limited`. `database_url`: an
    empty Postgres database instead of SQLite (`build_admin_harness`)."""
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
    monkeypatch.setenv("BRUTOR_ADMIN_CONSOLE_PUBLIC_URL", CONSOLE)
    h = build_admin_harness(
        [create_2fa_login_router(), create_me_router(), create_admin_session_router(),
         create_device_authorization_router(), create_service_account_router(), *routers],
        logger_name="cli-sessions",
        database_url=database_url,
    )
    from app.middleware.rate_limit import RateLimiter
    from tests.principal_matrix import unlimited_limiter

    h.app.state.rate_limiter = RateLimiter(None) if limited else unlimited_limiter()
    return h


def bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def cli_sign_in(h: AdminHarness, username: str = "admin_t1", tenant: str = "t1", **body) -> dict:
    """The password sign-in of a CLI (`client_kind: cli`); its answer."""
    r = h.client.post(
        LOGIN,
        json={"username": username, "password": PASSWORD, "tenant_id": tenant, "client_kind": "cli", **body},
        headers={"X-Brutor-Client": CLI_CLIENT},
    )
    assert r.status_code == 200, r.text
    return r.json()


def cli_headers(h: AdminHarness, username: str = "admin_t1", tenant: str = "t1", **body) -> Dict[str, str]:
    return {**bearer(cli_sign_in(h, username, tenant, **body)["access_token"]), "X-Brutor-Client": CLI_CLIENT}


def cli_headers_2fa(h: AdminHarness, secret: str, clock: "Clock", username: str = "admin_t1",
                    tenant: str = "t1") -> Dict[str, str]:
    """A CLI's sign-in of a person with a second factor (the code step
    completes it); the clock then moves to the next step, since the code used
    at sign-in is spent."""
    r = h.client.post(
        LOGIN,
        json={"username": username, "password": PASSWORD, "tenant_id": tenant, "client_kind": "cli"},
        headers={"X-Brutor-Client": CLI_CLIENT},
    )
    assert r.status_code == 200 and r.json().get("requires_2fa"), r.text
    done = h.client.post("/v1/admin/users/login/2fa",
                         json={"temp_token": r.json()["temp_token"], "code": code(secret, clock)})
    assert done.status_code == 200, done.text
    clock.next_step()
    return {**bearer(done.json()["access_token"]), "X-Brutor-Client": CLI_CLIENT}


def console_sign_in(h: AdminHarness, username: str = "admin_t1", tenant: str = "t1") -> Tuple[TestClient, Dict[str, str]]:
    """The Admin Console signed in as `username`: a browser client holding
    the session cookie, and the CSRF header its writes send."""
    browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
    r = browser.post(LOGIN, json={"username": username, "password": PASSWORD, "tenant_id": tenant})
    assert r.status_code == 200, r.text
    assert "access_token" not in r.json()
    return browser, {"X-CSRF-Token": r.json()["csrf_token"]}


def add_admin(h: AdminHarness, tenant: str, username: str, permissions: Iterable[str]) -> str:
    """A tenant administrator holding exactly `permissions`; its id."""
    from app.core.admin_user.services.unified_auth_service import UnifiedAuthService

    s = h.Factory()
    try:
        role = TenantRole(id=f"role-{uuid.uuid4().hex[:12]}", tenant_id=tenant, name=f"role-{username}",
                          description="test", is_system=False)
        s.add(role)
        s.flush()
        for value in sorted(set(permissions)):
            s.add(TenantRolePermission(id=f"perm-{uuid.uuid4().hex[:10]}", role_id=role.id, permission=value))
        admin = UnifiedAuthService().create_tenant_admin(
            username=username, email=f"{username}@{tenant}.example", password=PASSWORD,
            tenant_id=tenant, db=s, role_id=role.id,
        )
        s.commit()
        return admin.id
    finally:
        s.close()


class Clock:
    """The clock TOTP codes are checked against, moved by the test."""

    def __init__(self, monkeypatch, start: float = 1_900_000_000.0) -> None:
        self.now = start
        monkeypatch.setattr(totp_service, "_now", lambda: self.now)

    def next_step(self) -> None:
        self.now += 30


def enable_totp(h: AdminHarness, username: str = "admin_t1", tenant: str = "t1") -> str:
    """Enrol a second factor for `username`; its secret."""
    secret = pyotp.random_base32(length=32)
    s = h.Factory()
    try:
        row = s.query(TenantAdmin).filter(TenantAdmin.username == username, TenantAdmin.tenant_id == tenant).one()
        row.totp_secret = totp_service.seal_totp_secret(row, secret)
        row.totp_enabled = True
        s.commit()
    finally:
        s.close()
    return secret


def code(secret: str, clock: Clock) -> str:
    return pyotp.TOTP(secret).at(clock.now)


def step_up(secret: str, clock: Clock) -> Dict[str, str]:
    return {"X-Brutor-Step-Up": f"totp={code(secret, clock)}"}


def audit_rows(h: AdminHarness, action: str, tenant: str = "t1") -> List[TenantAdminAuditLog]:
    s = h.Factory()
    try:
        return (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.tenant_id == tenant, TenantAdminAuditLog.action == action)
            .order_by(TenantAdminAuditLog.timestamp)
            .all()
        )
    finally:
        s.close()


def start_device(h: AdminHarness, **body) -> dict:
    r = h.client.post(DEVICE, json=body, headers={"X-Brutor-Client": CLI_CLIENT, "User-Agent": CLI_CLIENT})
    assert r.status_code == 200, r.text
    return r.json()


def poll(h: AdminHarness, device_code: str, headers: Optional[Dict[str, str]] = None):
    """A poll as the CLI sends it: its label and user agent on every request
    (`headers` replaces them)."""
    sent = {"X-Brutor-Client": CLI_CLIENT, "User-Agent": CLI_CLIENT} if headers is None else headers
    return h.client.post(f"{DEVICE}/token", json={"device_code": device_code}, headers=sent)


def code_of(response) -> Optional[str]:
    detail = response.json().get("detail")
    return detail.get("code") if isinstance(detail, dict) else None
