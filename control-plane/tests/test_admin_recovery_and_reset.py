# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator who lost the second factor gets back in, and nobody else
does (`app/services/mfa/recovery_codes.py`, `endpoints/admin/mfa_resets.py`,
`app/services/mfa/break_glass.py`).

  * Enabling 2FA hands out recovery codes, stored hashed; each signs in once;
    two requests with the same code at once: one passes. Regenerating
    replaces them all. Status says how many are left.
  * Another administrator resets a tenant administrator's second factor only
    under dual control: requested by one holder of `admin:mfa:reset`,
    approved by a second who is neither the requester nor the target. Never
    one's own; never across tenants; at most one pending; a pending request
    expires. The reset removes the secret and the codes and ends the
    sessions; every step is audited.
  * The break-glass command resets with an operator and a witness, writes
    the record and an audit row, and refuses without a witness or a reason.
  * A security notice that cannot be sent is logged and alerted, not dropped.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from click.testing import CliRunner

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_me_router, create_mfa_router
from app.api.v1.endpoints.admin.mfa_resets import create_mfa_reset_router
from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog, TenantAdminSession
from app.database.models.admin_mfa import AdminMfaReset, AdminRecoveryCode
from app.database.models.system_alert import SystemAlert
from app.services.mfa import notify, recovery_codes
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness, throwaway_pg_database
from tests.totp_codes import next_code, totp_steps  # noqa: F401 (totp_steps: an autouse fixture)

LOGIN = "/v1/admin/users/tenant/login"


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_me_router(), create_mfa_router(), create_2fa_login_router(), create_mfa_reset_router()],
        logger_name="mfa-recovery",
    )
    yield harness
    harness.close()


def _enable(h, headers):
    setup = h.client.post("/v1/admin/users/me/2fa/setup", headers=headers, json={"current_password": PASSWORD})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    r = h.client.post("/v1/admin/users/me/2fa/verify", headers=headers, json={"code": next_code(secret)})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def _challenge(h, username="admin_t1", tenant="t1"):
    r = h.client.post(LOGIN, json={"username": username, "password": PASSWORD, "tenant_id": tenant})
    assert r.status_code == 200 and r.json().get("requires_2fa"), r.text
    return r.json()["temp_token"]


def _second_step(h, code, username="admin_t1", tenant="t1"):
    return h.client.post("/v1/admin/users/login/2fa", json={"temp_token": _challenge(h, username, tenant), "code": code})


class TestRecoveryCodes:
    def test_codes_are_hashed_and_each_signs_in_once(self, h):
        headers = h.headers("t1")
        _secret, codes = _enable(h, headers)
        assert len(codes) == recovery_codes.COUNT and len(set(codes)) == recovery_codes.COUNT
        s = h.Factory()
        try:
            stored = [r.code_sha256 for r in s.query(AdminRecoveryCode).all()]
            assert len(stored) == recovery_codes.COUNT and not any(c in str(stored) for c in codes)
        finally:
            s.close()
        r = _second_step(h, codes[0].lower().replace("-", " "))
        assert r.status_code == 200, r.text
        assert _second_step(h, codes[0]).status_code == 401
        status = h.client.get("/v1/admin/users/me/2fa/status", headers={"Authorization": f"Bearer {r.json()['token']}"})
        assert status.json()["recovery_codes_remaining"] == recovery_codes.COUNT - 1

    def test_regenerating_replaces_every_code(self, h):
        headers = h.headers("t1")
        secret, old = _enable(h, headers)
        r = h.client.post(
            "/v1/admin/users/me/2fa/recovery-codes", headers=headers, json={"code": next_code(secret)}
        )
        assert r.status_code == 200, r.text
        new = r.json()["recovery_codes"]
        assert set(new).isdisjoint(old)
        assert _second_step(h, old[1]).status_code == 401
        assert _second_step(h, new[1]).status_code == 200

    def test_regenerating_needs_the_current_code(self, h):
        headers = h.headers("t1")
        _enable(h, headers)
        r = h.client.post("/v1/admin/users/me/2fa/recovery-codes", headers=headers, json={"code": "000000"})
        assert r.status_code == 401

    def test_disabling_removes_the_codes(self, h):
        headers = h.headers("t1")
        secret, _ = _enable(h, headers)
        r = h.client.post("/v1/admin/users/me/2fa/disable", headers=headers, json={"code": next_code(secret)})
        assert r.status_code == 200
        s = h.Factory()
        try:
            assert s.query(AdminRecoveryCode).count() == 0
        finally:
            s.close()


@pytest.fixture()
def h_pg():
    for url in throwaway_pg_database("fx_auth_recovery"):
        if url is None:
            pytest.skip("BRUTOR_PG_TESTS is not 1")
        harness = build_admin_harness(
            [create_me_router(), create_mfa_router(), create_2fa_login_router()], logger_name="mfa-race",
            database_url=url,
        )
        yield harness
        harness.close()


def test_one_code_sent_twice_at_once_signs_in_once(h_pg):
    h = h_pg
    _secret, codes = _enable(h, h.headers("t1"))
    # As many as the second step's limit per account lets through.
    tokens = [_challenge(h) for _ in range(5)]
    results = []
    lock = threading.Lock()
    barrier = threading.Barrier(len(tokens))

    def go(token):
        barrier.wait()
        r = h.client.post("/v1/admin/users/login/2fa", json={"temp_token": token, "code": codes[0]})
        with lock:
            results.append(r.status_code)

    threads = [threading.Thread(target=go, args=(t,)) for t in tokens]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [200] + [401] * 4


# -- Resets -------------------------------------------------------------------

RESETS = "/v1/admin/mfa-resets"
WHY = "Lost phone; identity checked on a video call."


def _admin(h, tenant, name, permissions=(Permission.ADMIN_MFA_RESET,)):
    return h.limited_headers(tenant, list(permissions), username=name)


def _target_with_2fa(h, name="target_t1", tenant="t1", permissions=(Permission.ADMIN_AUDIT_READ,)):
    headers = _admin(h, tenant, name, permissions=list(permissions))
    _enable(h, headers)
    s = h.Factory()
    try:
        return s.query(TenantAdmin).filter(TenantAdmin.username == name).one().id, headers
    finally:
        s.close()


class TestResets:
    def test_dual_control_resets_and_ends_sessions(self, h):
        target_id, target_headers = _target_with_2fa(h)
        alice, bob = _admin(h, "t1", "alice_t1"), _admin(h, "t1", "bob_t1")
        r = h.client.post(RESETS, headers=alice, json={"admin_type": "tenant", "admin_id": target_id, "reason": WHY})
        assert r.status_code == 201 and r.json()["status"] == "pending", r.text
        reset_id = r.json()["id"]
        # The requester cannot approve; the target cannot either.
        assert h.client.post(f"{RESETS}/{reset_id}/approve", headers=alice).json()["detail"]["code"] == "mfa_reset_dual_control"
        r = h.client.post(f"{RESETS}/{reset_id}/approve", headers=bob)
        assert r.status_code == 200 and r.json()["status"] == "completed" and r.json()["approved_by"] == "bob_t1"
        s = h.Factory()
        try:
            row = s.query(TenantAdmin).filter(TenantAdmin.id == target_id).one()
            assert (row.totp_enabled, row.totp_secret) == (False, None)
            assert s.query(AdminRecoveryCode).filter(AdminRecoveryCode.admin_id == target_id).count() == 0
            assert s.query(TenantAdminSession).filter(
                TenantAdminSession.admin_id == target_id, TenantAdminSession.is_active.is_(True)
            ).count() == 0
            actions = {a.action for a in s.query(TenantAdminAuditLog).all()}
            assert {"admin_mfa_reset_requested", "admin_mfa_reset_completed"} <= actions
        finally:
            s.close()
        assert h.client.get("/v1/admin/users/me/2fa/status", headers=target_headers).status_code == 401

    def test_the_target_cannot_approve_its_own_reset(self, h):
        alice = _admin(h, "t1", "alice_t1")
        # carol holds the permission, so only the rule refuses her.
        target_id, carol = _target_with_2fa(h, name="carol_t1", permissions=[Permission.ADMIN_MFA_RESET])
        reset_id = h.client.post(
            RESETS, headers=alice, json={"admin_type": "tenant", "admin_id": target_id, "reason": WHY}
        ).json()["id"]
        r = h.client.post(f"{RESETS}/{reset_id}/approve", headers=carol)
        assert r.status_code in (401, 403)

    def test_never_ones_own(self, h):
        target_id, dave = _target_with_2fa(h, name="dave_t1", permissions=[Permission.ADMIN_MFA_RESET])
        r = h.client.post(RESETS, headers=dave, json={"admin_type": "tenant", "admin_id": target_id, "reason": WHY})
        assert r.status_code == 403 and r.json()["detail"]["code"] == "mfa_reset_of_self"

    def test_never_across_tenants(self, h):
        target_id, _ = _target_with_2fa(h)
        eve = _admin(h, "t2", "eve_t2")
        r = h.client.post(RESETS, headers=eve, json={"admin_type": "tenant", "admin_id": target_id, "reason": WHY})
        assert r.status_code == 404

    def test_without_the_permission(self, h):
        target_id, _ = _target_with_2fa(h)
        nobody = _admin(h, "t1", "nobody_t1", permissions=[Permission.ADMIN_USER_READ])
        r = h.client.post(RESETS, headers=nobody, json={"admin_type": "tenant", "admin_id": target_id, "reason": WHY})
        assert r.status_code == 403

    def test_one_pending_at_a_time_and_a_pending_one_expires(self, h):
        target_id, _ = _target_with_2fa(h)
        alice, bob = _admin(h, "t1", "alice_t1"), _admin(h, "t1", "bob_t1")
        body = {"admin_type": "tenant", "admin_id": target_id, "reason": WHY}
        reset_id = h.client.post(RESETS, headers=alice, json=body).json()["id"]
        assert h.client.post(RESETS, headers=bob, json=body).json()["detail"]["code"] == "mfa_reset_pending"

        def age(s):
            s.query(AdminMfaReset).filter(AdminMfaReset.id == reset_id).update(
                {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}
            )

        h.seed(age)
        r = h.client.post(f"{RESETS}/{reset_id}/approve", headers=bob)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "mfa_reset_not_pending"
        assert h.client.post(RESETS, headers=bob, json=body).status_code == 201


# -- Break glass ----------------------------------------------------------------


class TestBreakGlass:
    def _run(self, h, monkeypatch, *args):
        import app.services.mfa.break_glass as module
        from app.services.mfa.break_glass import admin_2fa_reset

        monkeypatch.setattr(module, "_engine", lambda: h.engine)
        monkeypatch.setattr(module, "_operator", lambda: "ops@host")
        return CliRunner().invoke(admin_2fa_reset, list(args))

    def test_it_resets_and_writes_the_record_and_the_audit(self, h, monkeypatch):
        target_id, _ = _target_with_2fa(h)
        result = self._run(h, monkeypatch, "TARGET_T1", "--tenant", "t1", "--reason", WHY, "--witness", "Jane Roe")
        assert result.exit_code == 0, result.output
        s = h.Factory()
        try:
            assert s.query(TenantAdmin).filter(TenantAdmin.id == target_id).one().totp_enabled is False
            (reset,) = s.query(AdminMfaReset).all()
            assert (reset.via, reset.status, reset.requested_by_name, reset.approved_by_name) == (
                "break_glass", "completed", "ops@host", "Jane Roe"
            )
            (audit,) = s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "admin_mfa_reset_break_glass"
            ).all()
            assert audit.details["witness"] == "Jane Roe" and audit.details["operator"] == "ops@host"
        finally:
            s.close()

    def test_it_takes_the_passkeys_and_can_end_passkeys_only(self, h, monkeypatch):
        """For a console whose address has no passkeys any more: otherwise the
        next sign-in would ask for one that nobody can make there."""
        from app.database.models.admin_passkey import AdminPasskey
        from app.database.models.tenant import Tenant

        def passkeys_only(s):
            admin = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one()
            s.add(AdminPasskey(id="p", principal="tenant", admin_id=admin.id, tenant_id="t1", rp_id="old.example", credential_id=b"c",
                               public_key=b"k", sign_count=0, backup_eligible=False, backed_up=False, transports=[], name="Mac"))
            s.query(Tenant).filter(Tenant.id == "t1").update({"passkeys_only_app_until": datetime.now(timezone.utc)})
        h.seed(passkeys_only)
        who = ["admin_t1", "--tenant", "t1", "--reason", WHY, "--witness", "Jane Roe"]

        def state():
            with h.Factory() as s:
                return s.query(AdminPasskey).count(), s.get(Tenant, "t1").passkeys_only_app_until is None

        assert self._run(h, monkeypatch, *who).exit_code == 0 and state() == (0, False)
        done = self._run(h, monkeypatch, *who, "--end-passkeys-only")
        assert done.exit_code == 0 and "may use authenticator apps again" in done.output and state() == (0, True)
        assert self._run(h, monkeypatch, *who, "--end-passkeys-only").exit_code == 2

    @pytest.mark.parametrize("args", [
        ["target_t1", "--tenant", "t1", "--reason", "short", "--witness", "Jane Roe"],
        ["target_t1", "--tenant", "t1", "--reason", WHY, "--witness", " "],
        ["target_t1", "--tenant", "t1", "--reason", WHY, "--witness", "ops"],
        ["nobody", "--tenant", "t1", "--reason", WHY, "--witness", "Jane Roe"],
    ])
    def test_it_refuses_and_changes_nothing(self, h, monkeypatch, args):
        target_id, _ = _target_with_2fa(h)
        result = self._run(h, monkeypatch, *args)
        assert result.exit_code == 2, result.output
        s = h.Factory()
        try:
            assert s.query(TenantAdmin).filter(TenantAdmin.id == target_id).one().totp_enabled is True
            assert s.query(AdminMfaReset).count() == 0
        finally:
            s.close()


# -- Notices ----------------------------------------------------------------------


def test_a_notice_that_cannot_be_sent_is_logged_and_alerted(h, monkeypatch, caplog):
    from app.services.email import email_service

    async def broken(self, *a, **k):
        raise ConnectionError("smtp down")

    monkeypatch.setattr(email_service.EmailService, "security_notice", broken)
    monkeypatch.setattr(email_service.EmailService, "__init__", lambda self, *a, **k: None)
    s = h.Factory()
    try:
        row = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one()
        assert notify.send(row, "2fa_enabled", db=s) is False
        assert notify.send(row, "2fa_reset", db=s) is False
        (alert,) = s.query(SystemAlert).all()
        assert alert.tenant_id == "t1" and alert.occurrence_count == 2 and alert.status == "active"
    finally:
        s.close()
    assert "security notice could not be sent" in caplog.text
