# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A person's CLI session (`app/core/admin_user/cli_sessions.py`), over HTTP.

* The password sign-in with `client_kind: cli` issues it: an opaque `bcs_`
  bearer token, of kind `cli`, the person's own; never to a browser. A second
  factor owed completes it as the same kind.
* Its scope is never wider than the person's: `scope` and `read_only` narrow
  it, a permission the person does not hold is never granted, and every
  route asks the narrowed set.
* Eight hours idle, thirty days at most; listed with the person's sessions,
  revoked like them, ended by a password change and by signing out.
* Its requests are recorded under the `cli` channel, verified; a header
  never makes a session a CLI one, and a CLI token is never a cookie.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.composition.principals import AUTOMATION, HUMAN_SESSION, PrincipalRegistry, PrincipalSpec
from app.core.admin_user import cli_sessions, session_kinds
from app.database.models.admin import TenantAdminSession
from tests.admin_endpoint_harness import PASSWORD
from tests.cli_session_harness import (
    CLI_CLIENT,
    CONSOLE,
    LOGIN,
    Clock,
    add_admin,
    audit_rows,
    bearer,
    build,
    cli_headers,
    cli_sign_in,
    code,
    code_of,
    console_sign_in,
    enable_totp,
)

ME = "/v1/admin/session"
SESSIONS = "/v1/admin/users/tenant/sessions"
SA = "/v1/admin/service-accounts"


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch)
    yield harness
    harness.close()


def _row(h, session_id) -> TenantAdminSession:
    s = h.Factory()
    try:
        return s.get(TenantAdminSession, session_id)
    finally:
        s.close()


def _set(h, session_id, **values):
    s = h.Factory()
    try:
        row = s.get(TenantAdminSession, session_id)
        for k, v in values.items():
            setattr(row, k, v)
        s.commit()
    finally:
        s.close()


class TestThePasswordSignInIssuesACliSession:
    def test_client_kind_cli_issues_an_opaque_session_of_kind_cli(self, h):
        answer = cli_sign_in(h, host_label="dev-laptop")
        token = answer["access_token"]
        assert token.startswith("bcs_") and len(token) == 47
        assert answer["session_kind"] == "cli" and answer["token_type"] == "bearer"
        assert answer["scope"] is None
        assert answer["idle_timeout_seconds"] == 8 * 3600
        assert 30 * 86400 - 60 <= answer["expires_in"] <= 30 * 86400
        row = _row(h, answer["session_id"])
        assert (row.kind, row.host_label, row.client) == ("cli", "dev-laptop", CLI_CLIENT)
        # Only its SHA-256 is kept.
        assert row.token_hash == cli_sessions.sha256_hex(token) and token not in (row.token_hash or "")

        me = h.client.get(ME, headers=bearer(token)).json()
        assert (me["session_kind"], me["channel"], me["scope"], me["step_up_for_decisions"]) == ("cli", "cli", None, True)
        assert me["idle_expires_at"] and me["expires_at"] and me["csrf_token"] is None

    def test_without_client_kind_the_session_is_as_before(self, h):
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"})
        assert r.status_code == 200
        assert r.json()["session_kind"] == "console" and not r.json()["access_token"].startswith("bcs_")
        me = h.client.get(ME, headers=bearer(r.json()["access_token"])).json()
        assert (me["session_kind"], me["channel"], me["step_up_for_decisions"]) == ("console", "api_token", False)

    def test_a_browser_is_never_given_one(self, h):
        browser = h.client.__class__(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        r = browser.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                      "client_kind": "cli"})
        assert r.status_code == 400 and code_of(r) == "cli_session_not_for_browser"
        assert "set-cookie" not in r.headers

    @pytest.mark.parametrize("body", [
        {"scope": ["admin:audit:read"]}, {"read_only": True}, {"host_label": "x"},
        {"client_kind": "console", "read_only": True}, {"client_kind": "app"},
    ])
    def test_narrowing_is_for_a_cli_session_only_and_the_kinds_are_enumerated(self, h, body):
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1", **body})
        assert r.status_code == 422, r.text

    def test_a_wrong_password_is_refused_as_ever(self, h):
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": "wrong", "tenant_id": "t1",
                                       "client_kind": "cli"})
        assert r.status_code == 401
        s = h.Factory()
        try:
            assert s.query(TenantAdminSession).filter(TenantAdminSession.kind == "cli").count() == 0
        finally:
            s.close()

    def test_a_second_factor_owed_completes_as_a_cli_session(self, h, monkeypatch):
        clock = Clock(monkeypatch)
        secret = enable_totp(h)
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli", "read_only": True})
        assert r.status_code == 200 and r.json()["requires_2fa"] is True
        done = h.client.post("/v1/admin/users/login/2fa",
                             json={"temp_token": r.json()["temp_token"], "code": code(secret, clock)})
        assert done.status_code == 200, done.text
        body = done.json()
        assert body["access_token"].startswith("bcs_") and body["session_kind"] == "cli"
        from app.composition.permissions import PERMISSIONS

        assert body["scope"] and all(PERMISSIONS.is_read_only(p) for p in body["scope"])

    def test_the_second_step_of_a_cli_sign_in_refuses_a_browser(self, h, monkeypatch):
        clock = Clock(monkeypatch)
        secret = enable_totp(h)
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli"})
        from app.core.admin_user.browser_session import CHALLENGE_COOKIE

        browser = h.client.__class__(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        done = browser.post("/v1/admin/users/login/2fa", json={"code": code(secret, clock)},
                            headers={"Cookie": f"{CHALLENGE_COOKIE}={r.json()['temp_token']}"})
        assert done.status_code == 400 and code_of(done) == "cli_session_not_for_browser"


class TestTheScopeIsNeverWiderThanThePersons:
    def test_read_only_keeps_the_read_only_permissions_and_refuses_writes(self, h):
        headers = cli_headers(h, read_only=True)
        me = h.client.get(ME, headers=headers).json()
        from app.composition.permissions import PERMISSIONS

        assert me["scope"] and all(PERMISSIONS.is_read_only(p) for p in me["scope"])
        assert h.client.get(SA, headers=headers).status_code == 200  # service_account:read is read-only
        r = h.client.post(SA, headers=headers, json={"name": "bot-x", "permissions": ["admin:audit:read"]})
        assert r.status_code == 403, r.text

    def test_scope_narrows_to_the_permissions_named(self, h):
        answer = cli_sign_in(h, scope=["admin:audit:read", "service_account:read"])
        assert answer["scope"] == ["admin:audit:read", "service_account:read"]
        headers = bearer(answer["access_token"])
        assert h.client.get(SA, headers=headers).status_code == 200
        assert h.client.get("/v1/admin/users/tenant", headers=headers).status_code == 403

    def test_a_permission_the_person_does_not_hold_is_never_granted(self, h):
        add_admin(h, "t1", "reader", ["admin:audit:read"])
        answer = cli_sign_in(h, "reader", scope=["admin:audit:read", "service_account:manage"])
        assert answer["scope"] == ["admin:audit:read"]
        r = h.client.post(SA, headers=bearer(answer["access_token"]),
                          json={"name": "bot-x", "permissions": ["admin:audit:read"]})
        assert r.status_code == 403

    def test_a_scope_that_keeps_nothing_or_names_no_permission_is_refused(self, h):
        add_admin(h, "t1", "reader", ["admin:audit:read"])
        r = h.client.post(LOGIN, json={"username": "reader", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli", "scope": ["service_account:manage"]})
        assert r.status_code == 422 and code_of(r) == "scope_empty"
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli", "scope": ["no:such:permission"]})
        assert r.status_code == 422 and code_of(r) == "unknown_permission"

    def test_a_permission_the_role_loses_leaves_the_session_too(self, h):
        add_admin(h, "t1", "auditor", ["admin:audit:read", "service_account:read"])
        headers = cli_headers(h, "auditor")
        assert h.client.get(SA, headers=headers).status_code == 200
        from app.database.models.admin import TenantRolePermission

        from app.database.models.admin import TenantRole

        s = h.Factory()
        try:
            role = s.query(TenantRole).filter(TenantRole.name == "role-auditor").one()
            s.query(TenantRolePermission).filter(
                TenantRolePermission.role_id == role.id, TenantRolePermission.permission == "service_account:read"
            ).delete()
            s.commit()
        finally:
            s.close()
        assert h.client.get(SA, headers=headers).status_code == 403

    def test_the_narrowing_is_the_requests_only(self, h):
        """A narrowed session leaves the person's other sessions whole."""
        narrow = cli_headers(h, read_only=True)
        whole = h.headers("t1")
        assert h.client.post(SA, headers=narrow, json={"name": "bot-narrow", "permissions": ["admin:audit:read"]}).status_code == 403
        assert h.client.post(SA, headers=whole, json={"name": "bot-whole", "permissions": ["admin:audit:read"]}).status_code in (200, 201)


class TestItsLifetime:
    def test_eight_hours_idle_ends_it(self, h):
        answer = cli_sign_in(h)
        _set(h, answer["session_id"], last_activity=datetime.now(timezone.utc) - timedelta(hours=8, seconds=1))
        r = h.client.get(ME, headers=bearer(answer["access_token"]))
        assert r.status_code == 401 and code_of(r) == "session_ended"
        row = _row(h, answer["session_id"])
        assert (row.is_active, row.deactivation_reason) == (False, "idle_timeout")

    def test_a_request_within_eight_hours_keeps_it(self, h):
        answer = cli_sign_in(h)
        _set(h, answer["session_id"], last_activity=datetime.now(timezone.utc) - timedelta(hours=7, minutes=59))
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 200
        row = _row(h, answer["session_id"])
        last = row.last_activity if row.last_activity.tzinfo else row.last_activity.replace(tzinfo=timezone.utc)
        assert datetime.now(timezone.utc) - last < timedelta(minutes=1)

    def test_thirty_days_end_it_whatever_the_activity(self, h):
        answer = cli_sign_in(h)
        _set(h, answer["session_id"], expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 401
        assert _row(h, answer["session_id"]).deactivation_reason == "expired"


class TestListedAndRevocable:
    def test_it_is_listed_with_its_kind_and_revoked_like_any_session(self, h):
        answer = cli_sign_in(h, host_label="ci-box", read_only=True)
        listed = h.client.get(SESSIONS, headers=h.headers("t1")).json()["sessions"]
        (mine,) = [x for x in listed if x["id"] == answer["session_id"]]
        assert (mine["kind"], mine["host_label"], mine["client"]) == ("cli", "ci-box", CLI_CLIENT)
        assert mine["scope"] == answer["scope"] and mine["idle_expires_at"]
        r = h.client.post(f"{SESSIONS}/{answer['session_id']}/revoke", headers=h.headers("t1"))
        assert r.status_code == 200
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 401

    def test_its_own_listing_marks_it_current(self, h):
        headers = cli_headers(h)
        listed = h.client.get(SESSIONS, headers=headers).json()
        (current,) = [x for x in listed["sessions"] if x["is_current"]]
        assert current["kind"] == "cli" and listed["current_session_id"] == current["id"]

    def test_the_system_sessions_view_lists_its_kind(self, h):
        from app.services.system_ops.sessions import list_admin_sessions

        answer = cli_sign_in(h, host_label="ops")
        s = h.Factory()
        try:
            rows, total = list_admin_sessions(s, "t1")
        finally:
            s.close()
        (row,) = [r for r in rows if r["id"] == answer["session_id"]]
        assert row["extra"]["session_kind"] == "cli" and row["extra"]["host_label"] == "ops"
        assert total == len(rows)

    def test_the_system_sessions_view_neither_lists_nor_counts_an_idle_one(self, h):
        """A CLI session past its idle timeout cannot act: it is not on the page and not in `total`,
        so the pages and the total agree (the filter is the query's, not the page's)."""
        from app.services.system_ops.sessions import list_admin_sessions

        idle = cli_sign_in(h, host_label="idle")
        live = cli_sign_in(h, host_label="live")
        _set(h, idle["session_id"], last_activity=datetime.now(timezone.utc) - timedelta(hours=8, seconds=1))
        s = h.Factory()
        try:
            rows, total = list_admin_sessions(s, "t1")
            first, first_total = list_admin_sessions(s, "t1", limit=1, offset=0)
        finally:
            s.close()
        ids = {r["id"] for r in rows}
        assert live["session_id"] in ids and idle["session_id"] not in ids
        assert total == len(rows) == first_total and len(first) == 1

    def test_a_password_change_ends_it(self, h):
        answer = cli_sign_in(h)
        console = h.headers("t1")
        r = h.client.post("/v1/admin/users/me/change-password", headers=console,
                          json={"current_password": PASSWORD, "new_password": "An0ther-Secret-Pass!"})
        assert r.status_code == 200, r.text
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 401
        assert _row(h, answer["session_id"]).deactivation_reason == "password_changed"

    def test_signing_out_ends_it(self, h):
        answer = cli_sign_in(h)
        r = h.client.post("/v1/admin/users/logout", headers=bearer(answer["access_token"]))
        assert r.status_code == 200
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 401
        assert _row(h, answer["session_id"]).deactivation_reason == "user_logout"

    def test_a_deactivated_person_has_no_session(self, h):
        answer = cli_sign_in(h)
        from app.database.models.admin import TenantAdmin

        s = h.Factory()
        try:
            s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one().is_active = False
            s.commit()
        finally:
            s.close()
        assert h.client.get(ME, headers=bearer(answer["access_token"])).status_code == 401


class TestTheChannelIsVerified:
    def test_its_requests_are_the_cli_channel(self, h):
        headers = cli_headers(h)
        h.client.post(SA, headers=headers, json={"name": "bot", "permissions": ["admin:audit:read"]})
        (row,) = audit_rows(h, "service_account_created")
        assert (row.channel, row.client) == ("cli", CLI_CLIENT)
        (login,) = [r for r in audit_rows(h, "tenant_admin_login") if (r.details or {}).get("session_kind") == "cli"]
        # The sign-in presented no credential yet: its row names the session
        # it issued, a CLI one.
        assert login.details["scope"] is None and (login.channel, login.client) == ("cli", CLI_CLIENT)

    def test_a_password_sign_in_for_a_bearer_console_session_stays_api_token(self, h):
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"})
        assert r.status_code == 200, r.text
        (login,) = [r for r in audit_rows(h, "tenant_admin_login") if (r.details or {}).get("session_kind") != "cli"]
        assert login.channel == "api_token"

    def test_a_refused_cli_password_sign_in_is_the_cli_channel(self, h):
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": "wrong", "tenant_id": "t1",
                                       "client_kind": "cli"}, headers={"X-Brutor-Client": CLI_CLIENT})
        assert r.status_code == 401
        (failed,) = audit_rows(h, "tenant_admin_login_failed")
        assert (failed.channel, failed.client) == ("cli", CLI_CLIENT)

    def test_both_steps_of_a_cli_sign_in_with_a_second_factor_are_the_cli_channel(self, h, monkeypatch):
        clock = Clock(monkeypatch)
        secret = enable_totp(h)
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli"}, headers={"X-Brutor-Client": CLI_CLIENT})
        (challenge,) = audit_rows(h, "tenant_admin_login_2fa_challenge")
        done = h.client.post("/v1/admin/users/login/2fa",
                             json={"temp_token": r.json()["temp_token"], "code": code(secret, clock)},
                             headers={"X-Brutor-Client": CLI_CLIENT})
        assert done.status_code == 200, done.text
        (completed,) = [x for x in audit_rows(h, "admin_login_2fa") if x.success]
        assert (challenge.channel, completed.channel, completed.client) == ("cli", "cli", CLI_CLIENT)

    def test_a_browser_sign_in_stays_the_console(self, h):
        console_sign_in(h)
        (login,) = audit_rows(h, "tenant_admin_login")
        assert login.channel == "console"

    @pytest.mark.parametrize("forged", [{"X-Brutor-Session-Kind": "cli"}, {"X-Brutor-Channel": "cli"},
                                        {"X-Brutor-Client": "brutor/0.12.0"}])
    def test_a_header_never_makes_a_session_a_cli_one(self, h, forged):
        r = h.client.get(ME, headers={**h.headers("t1"), **forged}).json()
        assert (r["session_kind"], r["channel"]) == ("console", "api_token")

    def test_a_cli_token_is_never_a_cookie(self, h):
        token = cli_sign_in(h)["access_token"]
        from app.core.admin_user.browser_session import SESSION_COOKIE

        browser = h.client.__class__(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        r = browser.get(ME, headers={"Cookie": f"{SESSION_COOKIE}={token}"})
        assert r.status_code == 401 and code_of(r) == "session_ended"

    @pytest.mark.parametrize("token", ["bcs_", "bcs_" + "A" * 43, "bcs_" + "A" * 200])
    def test_a_token_that_was_never_issued_opens_nothing(self, h, token):
        assert h.client.get(ME, headers=bearer(token)).status_code == 401

    def test_a_console_session_cannot_be_presented_as_a_cli_one(self, h):
        browser, csrf = console_sign_in(h)
        me = browser.get(ME).json()
        assert (me["session_kind"], me["channel"]) == ("console", "console")


class TestTheKindsAreAnExtensibleSet:
    def test_every_kind_has_its_row_and_the_cli_row_is_the_rfcs(self):
        assert set(session_kinds.SESSION_KINDS) == set(session_kinds.ClientKind)
        cli = session_kinds.SESSION_KINDS[session_kinds.ClientKind.CLI]
        assert (cli.idle_timeout, cli.absolute_lifetime) == (timedelta(hours=8), timedelta(days=30))
        assert cli.step_up_for_decisions and not cli.browser and cli.device_sign_in and cli.token_prefix == "bcs_"
        console = session_kinds.SESSION_KINDS[session_kinds.ClientKind.CONSOLE]
        assert not console.step_up_for_decisions and console.token_prefix is None

    def test_the_database_accepts_the_kinds_only(self):
        assert session_kinds.kind_check() == "kind IN ('cli', 'console')"

    def _spec(self, **kw):
        base = dict(name="x", credential_class=HUMAN_SESSION, verify=lambda *a: None,
                    resolve_tenant=lambda *a: "t", find_session=lambda *a: None)
        return PrincipalSpec(**{**base, **kw})

    def test_no_principal_may_claim_a_session_kinds_token_prefix(self):
        for prefix in ("bcs_", "bc", "bcs_x"):
            with pytest.raises(ValueError, match="session kind"):
                PrincipalRegistry([self._spec(credential_class=AUTOMATION, bearer_prefix=prefix,
                                              verify_bearer=lambda *a: None, bearer_tenant=lambda *a: None,
                                              audit_channel="api_token")])

    def test_automation_holds_no_session_of_a_kind(self):
        with pytest.raises(ValueError, match="person"):
            PrincipalRegistry([self._spec(credential_class=AUTOMATION, session_model=lambda: TenantAdminSession)])

    def test_the_service_account_principal_holds_none(self):
        from app.composition.principals import PRINCIPALS

        assert PRINCIPALS.get("service_account").session_model is None
        assert PRINCIPALS.get("tenant").session_model() is TenantAdminSession
