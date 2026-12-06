# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The CLI's device sign-in (`app/api/v1/endpoints/auth/device.py`), over HTTP:
the OAuth 2.0 Device Authorization Grant's flow and vocabulary (RFC 8628).

* The client starts it (public, limited per address) and gets a device code,
  a user code of eight letters without ambiguous ones, the Console page,
  the interval and ten minutes.
* It polls: `authorization_pending`; sooner than the interval `slow_down`
  (and the interval grows); `access_denied`; `expired_token`;
  `invalid_grant`. After an approval, a CLI session, once.
* The person approves in the Admin Console, signed in there with the session
  cookie and its CSRF token, after seeing the client, host label, address and
  scope; audited. A CLI session, a script's bearer session and automation
  never approve.
* The session is the approver's, with a scope no wider than theirs (an
  approver with fewer permissions grants fewer), granted again at issue.
* Guessing user codes is limited per account and address, and each wrong
  one is audited.
* The trail says what happened: the approval and the denial are the
  approver's `console` actions; the session's issue is the `cli` channel (the
  device code is the credential, whatever else the poll presents),
  attributed to the approver, with the polling client's label; an approval
  that can no longer issue is recorded as refused.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.auth import device as endpoint
from app.database.models.admin_device_authorization import AdminDeviceAuthorization
from tests.cli_session_harness import (
    CLI_CLIENT,
    CONSOLE,
    DEVICE,
    add_admin,
    audit_rows,
    bearer,
    build,
    cli_headers,
    code_of,
    console_sign_in,
    poll,
    start_device,
)

ME = "/v1/admin/session"
SA = "/v1/admin/service-accounts"


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch)
    yield harness
    harness.close()


def _rows(h):
    s = h.Factory()
    try:
        return s.query(AdminDeviceAuthorization).all()
    finally:
        s.close()


def _set_all(h, **values):
    s = h.Factory()
    try:
        for row in s.query(AdminDeviceAuthorization).all():
            for k, v in values.items():
                setattr(row, k, v)
        s.commit()
    finally:
        s.close()


def _approve(h, user_code, username="admin_t1"):
    browser, csrf = console_sign_in(h, username)
    return browser.post(f"{DEVICE}/{user_code}/approve", headers=csrf)


def _wait(h):
    """The interval has passed since the last poll."""
    _set_all(h, last_polled_at=datetime.now(timezone.utc) - timedelta(minutes=1))


class TestStarting:
    def test_it_answers_rfc_8628s_members(self, h):
        start = start_device(h, host_label="dev-laptop")
        assert start["device_code"].startswith("bdc_") and len(start["device_code"]) > 40
        user_code = start["user_code"]
        assert len(user_code) == 9 and user_code[4] == "-"
        assert all(c in endpoint.USER_CODE_ALPHABET for c in user_code.replace("-", ""))
        assert start["verification_uri"] == f"{CONSOLE}/device"
        assert start["verification_uri_complete"] == f"{CONSOLE}/device?user_code={user_code}"
        assert (start["expires_in"], start["interval"]) == (600, 5)

    def test_a_start_without_a_body_asks_for_every_permission_of_the_approver(self, h):
        r = h.client.post(DEVICE)
        assert r.status_code == 200, r.text
        (row,) = _rows(h)
        assert (row.client_kind, row.requested_scope, row.read_only) == ("cli", None, False)

    def test_neither_code_is_stored(self, h):
        start = start_device(h)
        (row,) = _rows(h)
        stored = " ".join(str(v) for v in row.__dict__.values())
        assert start["device_code"] not in stored
        assert start["user_code"].replace("-", "") not in stored
        assert (row.client, row.user_agent, row.status) == (CLI_CLIENT, CLI_CLIENT, "pending")

    def test_the_alphabet_has_no_vowel_and_no_letter_that_reads_as_another(self):
        alphabet = set(endpoint.USER_CODE_ALPHABET)
        assert len(alphabet) == 20
        assert not alphabet & set("AEIOUY")  # no word is spelled
        assert not alphabet & set("IO01")  # nothing reads as a digit

    @pytest.mark.parametrize("raw,expected", [
        ("bcdf-ghjk", "BCDFGHJK"), (" BCDF GHJK ", "BCDFGHJK"), ("BCDFGHJK", "BCDFGHJK"),
        ("BCDF-GHJ", None), ("BCDF-GHJA", None), ("BCDF-GHJ1", None), ("", None),
    ])
    def test_a_typed_code_is_normalised(self, raw, expected):
        assert endpoint.normalise_user_code(raw) == expected

    def test_an_unknown_permission_is_refused_at_the_start(self, h):
        r = h.client.post(DEVICE, json={"scope": ["no:such:thing"]})
        assert r.status_code == 422 and code_of(r) == "unknown_permission"

    def test_only_the_cli_kind_is_asked_for(self, h):
        assert h.client.post(DEVICE, json={"client_kind": "console"}).status_code == 422

    def test_without_the_consoles_address_it_is_unavailable(self, h, monkeypatch):
        monkeypatch.delenv("BRUTOR_ADMIN_CONSOLE_PUBLIC_URL")
        monkeypatch.setenv("BRUTOR_CORS_ORIGINS", f"{CONSOLE},https://portal.suite.test")
        r = h.client.post(DEVICE, json={})
        assert r.status_code == 503 and code_of(r) == "console_url_unset"
        monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
        assert h.client.post(DEVICE, json={}).json()["verification_uri"] == f"{CONSOLE}/device"


class TestPolling:
    def test_pending_then_slow_down_then_pending(self, h):
        start = start_device(h)
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "authorization_pending"
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "slow_down"
        assert r.json()["detail"]["interval"] == 10
        r = poll(h, start["device_code"])
        assert code_of(r) == "slow_down" and r.json()["detail"]["interval"] == 15
        _wait(h)
        assert code_of(poll(h, start["device_code"])) == "authorization_pending"

    @pytest.mark.parametrize("device_code", ["bdc_nope", "nope", "bcs_" + "A" * 43])
    def test_a_code_that_waits_for_nothing_is_invalid_grant(self, h, device_code):
        r = poll(h, device_code)
        assert r.status_code == 400 and code_of(r) == "invalid_grant"

    def test_ten_minutes_end_it(self, h):
        start = start_device(h)
        _set_all(h, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "expired_token"
        browser, csrf = console_sign_in(h)
        assert browser.get(f"{DEVICE}/{start['user_code']}").status_code == 404

    def test_a_denial_is_access_denied(self, h):
        start = start_device(h)
        browser, csrf = console_sign_in(h)
        r = browser.post(f"{DEVICE}/{start['user_code']}/deny", headers=csrf)
        assert r.status_code == 200 and r.json()["status"] == "denied"
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "access_denied"
        (row,) = audit_rows(h, "admin_device_authorization_denied")
        assert row.channel == "console" and row.details["host_label"] is None

    def test_an_approval_issues_the_approvers_cli_session_once(self, h):
        start = start_device(h, host_label="dev-laptop")
        assert _approve(h, start["user_code"]).status_code == 200
        _wait(h)
        r = poll(h, start["device_code"])
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["access_token"].startswith("bcs_") and body["session_kind"] == "cli"
        assert (body["username"], body["tenant_id"], body["admin_type"]) == ("admin_t1", "t1", "tenant")
        me = h.client.get(ME, headers=bearer(body["access_token"])).json()
        assert (me["session_kind"], me["channel"]) == ("cli", "cli")
        listed = h.client.get("/v1/admin/users/tenant/sessions", headers=h.headers("t1")).json()["sessions"]
        (row,) = [x for x in listed if x["id"] == body["session_id"]]
        assert (row["kind"], row["host_label"], row["client"]) == ("cli", "dev-laptop", CLI_CLIENT)
        # Once.
        again = poll(h, start["device_code"])
        assert again.status_code == 400 and code_of(again) == "invalid_grant"
        (issued,) = audit_rows(h, "admin_device_authorization_issued")
        assert (issued.resource_type, issued.resource_id) == ("admin_session", body["session_id"])
        assert issued.details["changes"]["status"] == {"before": "approved", "after": "issued"}
        assert "device_code_sha256" not in str(issued.details) and "user_code_sha256" not in str(issued.details)


class TestApprovingInTheConsole:
    def test_the_page_shows_what_asked(self, h):
        start = start_device(h, host_label="build-07", scope=["admin:audit:read"])
        browser, _ = console_sign_in(h)
        view = browser.get(f"{DEVICE}/{start['user_code'].lower()}").json()
        assert view["user_code"] == start["user_code"]
        assert (view["client"], view["host_label"], view["user_agent"]) == (CLI_CLIENT, "build-07", CLI_CLIENT)
        assert view["ip_address"] == "testclient"
        assert view["requested_scope"] == ["admin:audit:read"] and view["granted_scope"] == ["admin:audit:read"]
        assert view["client_kind"] == "cli" and view["expires_at"]

    def test_the_approval_is_audited_with_what_it_granted(self, h):
        start = start_device(h, host_label="build-07", read_only=True)
        r = _approve(h, start["user_code"])
        assert r.status_code == 200
        (row,) = audit_rows(h, "admin_device_authorization_approved")
        assert row.channel == "console" and row.success is True
        assert row.details["host_label"] == "build-07" and row.details["client"] == CLI_CLIENT
        assert row.details["read_only"] is True and row.details["granted_scope"] == r.json()["granted_scope"]

    def test_a_decision_is_made_once(self, h):
        start = start_device(h)
        assert _approve(h, start["user_code"]).status_code == 200
        browser, csrf = console_sign_in(h)
        assert browser.post(f"{DEVICE}/{start['user_code']}/deny", headers=csrf).status_code == 404

    def test_a_write_without_the_csrf_token_is_refused(self, h):
        start = start_device(h)
        browser, _ = console_sign_in(h)
        r = browser.post(f"{DEVICE}/{start['user_code']}/approve")
        assert r.status_code == 403
        assert _rows(h)[0].status == "pending"

    def test_a_cli_session_never_approves_another(self, h):
        """An agent holding the person's CLI session cannot mint more sessions."""
        start = start_device(h)
        r = h.client.post(f"{DEVICE}/{start['user_code']}/approve", headers=cli_headers(h))
        assert r.status_code == 403 and code_of(r) == "console_session_required"
        assert h.client.get(f"{DEVICE}/{start['user_code']}", headers=cli_headers(h)).status_code == 403
        assert _rows(h)[0].status == "pending"

    def test_a_scripts_bearer_session_does_not_approve_either(self, h):
        start = start_device(h)
        r = h.client.post(f"{DEVICE}/{start['user_code']}/approve", headers=h.headers("t1"))
        assert r.status_code == 403 and code_of(r) == "console_session_required"

    def test_a_service_account_does_not_approve(self, h):
        start = start_device(h)
        account = h.client.post(SA, headers=h.headers("t1"),
                                json={"name": "ci-bot", "permissions": ["admin:audit:read"]}).json()
        token = h.client.post(f"{SA}/{account['id']}/tokens", headers=h.headers("t1"), json={"name": "t"}).json()["token"]
        r = h.client.post(f"{DEVICE}/{start['user_code']}/approve", headers=bearer(token))
        assert r.status_code == 403
        assert _rows(h)[0].status == "pending"

    def test_anonymous_does_not_approve(self, h):
        start = start_device(h)
        assert h.client.post(f"{DEVICE}/{start['user_code']}/approve").status_code == 401


class TestTheScopeIsTheApproversAtMost:
    def test_an_approver_with_fewer_permissions_grants_fewer(self, h):
        add_admin(h, "t1", "auditor", ["admin:audit:read", "service_account:read"])
        start = start_device(h, scope=["admin:audit:read", "service_account:manage", "admin:user:create"])
        browser, csrf = console_sign_in(h, "auditor")
        view = browser.get(f"{DEVICE}/{start['user_code']}").json()
        assert view["granted_scope"] == ["admin:audit:read"]
        assert view["not_held"] == ["admin:user:create", "service_account:manage"]
        r = browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        assert r.json()["granted_scope"] == ["admin:audit:read"]
        _wait(h)
        body = poll(h, start["device_code"]).json()
        assert body["username"] == "auditor" and body["scope"] == ["admin:audit:read"]
        r = h.client.post(SA, headers=bearer(body["access_token"]),
                          json={"name": "escalate", "permissions": ["admin:audit:read"]})
        assert r.status_code == 403

    def test_an_unnarrowed_request_is_all_the_approver_holds_and_no_more(self, h):
        add_admin(h, "t1", "auditor", ["admin:audit:read"])
        start = start_device(h)
        browser, csrf = console_sign_in(h, "auditor")
        assert browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf).json()["granted_scope"] is None
        _wait(h)
        token = poll(h, start["device_code"]).json()["access_token"]
        assert h.client.get(SA, headers=bearer(token)).status_code == 403
        assert h.client.get("/v1/admin/users/audit-logs/export", params={"format": "jsonl"},
                            headers=bearer(token)).status_code in (200, 404)

    def test_a_request_the_approver_can_grant_nothing_of_is_refused(self, h):
        add_admin(h, "t1", "auditor", ["admin:audit:read"])
        start = start_device(h, scope=["service_account:manage"])
        browser, csrf = console_sign_in(h, "auditor")
        r = browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        assert r.status_code == 422 and code_of(r) == "scope_empty"

    def test_a_permission_lost_between_approval_and_poll_is_not_handed_out(self, h):
        add_admin(h, "t1", "operator", ["admin:audit:read", "service_account:read"])
        start = start_device(h, scope=["admin:audit:read", "service_account:read"])
        browser, csrf = console_sign_in(h, "operator")
        browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        from app.database.models.admin import TenantRole, TenantRolePermission

        s = h.Factory()
        try:
            role = s.query(TenantRole).filter(TenantRole.name == "role-operator").one()
            s.query(TenantRolePermission).filter(TenantRolePermission.role_id == role.id,
                                                 TenantRolePermission.permission == "service_account:read").delete()
            s.commit()
        finally:
            s.close()
        _wait(h)
        assert poll(h, start["device_code"]).json()["scope"] == ["admin:audit:read"]

    def test_an_approver_who_lost_everything_granted_issues_nothing(self, h):
        add_admin(h, "t1", "shrinking", ["admin:audit:read", "service_account:read"])
        start = start_device(h, scope=["service_account:read"])
        browser, csrf = console_sign_in(h, "shrinking")
        browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        from app.database.models.admin import TenantRole, TenantRolePermission

        s = h.Factory()
        try:
            role = s.query(TenantRole).filter(TenantRole.name == "role-shrinking").one()
            s.query(TenantRolePermission).filter(TenantRolePermission.role_id == role.id,
                                                 TenantRolePermission.permission == "service_account:read").delete()
            s.commit()
        finally:
            s.close()
        _wait(h)
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "access_denied"
        assert code_of(poll(h, start["device_code"])) == "invalid_grant"

    def test_an_approver_deactivated_before_the_poll_issues_nothing(self, h):
        add_admin(h, "t1", "leaver", ["admin:audit:read"])
        start = start_device(h)
        browser, csrf = console_sign_in(h, "leaver")
        browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        from app.database.models.admin import TenantAdmin

        s = h.Factory()
        try:
            s.query(TenantAdmin).filter(TenantAdmin.username == "leaver").one().is_active = False
            s.commit()
        finally:
            s.close()
        _wait(h)
        r = poll(h, start["device_code"])
        assert r.status_code == 400 and code_of(r) == "access_denied"


def _admin_id(h, username):
    from app.database.models.admin import TenantAdmin

    s = h.Factory()
    try:
        return s.query(TenantAdmin).filter(TenantAdmin.username == username).one().id
    finally:
        s.close()


def _deactivate(h, username):
    from app.database.models.admin import TenantAdmin

    s = h.Factory()
    try:
        s.query(TenantAdmin).filter(TenantAdmin.username == username).one().is_active = False
        s.commit()
    finally:
        s.close()


class TestTheTrailSaysWhatHappened:
    """The poll presents no session: the device code is its credential, and
    the session it issues is a CLI one. Its rows are the `cli` channel, never
    `api_token`, attributed to the person who approved."""

    def test_the_issue_is_the_cli_channel_attributed_to_the_approver(self, h):
        add_admin(h, "t1", "approver", ["admin:audit:read"])
        start = start_device(h, host_label="dev-laptop")
        browser, csrf = console_sign_in(h, "approver")
        assert browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf).status_code == 200
        _wait(h)
        body = poll(h, start["device_code"]).json()
        (approved,) = audit_rows(h, "admin_device_authorization_approved")
        (issued,) = audit_rows(h, "admin_device_authorization_issued")
        assert (approved.channel, issued.channel) == ("console", "cli")
        assert issued.admin_id == approved.admin_id == _admin_id(h, "approver")
        assert (issued.client, issued.user_agent) == (CLI_CLIENT, CLI_CLIENT)
        assert issued.success is True and issued.resource_id == body["session_id"]
        # What was issued is readable: no detail under a redacted key.
        assert issued.details["client_kind"] == "cli" and "session_kind" not in issued.details

    def test_a_poll_without_a_label_is_still_the_cli_channel(self, h):
        start = start_device(h)
        assert _approve(h, start["user_code"]).status_code == 200
        _wait(h)
        assert poll(h, start["device_code"], headers={}).status_code == 200
        (issued,) = audit_rows(h, "admin_device_authorization_issued")
        assert (issued.channel, issued.client) == ("cli", None)

    @pytest.mark.parametrize("forged", [{"X-Brutor-Channel": "console"}, {"X-Brutor-Session-Kind": "console"}])
    def test_no_header_names_the_channel(self, h, forged):
        start = start_device(h)
        assert _approve(h, start["user_code"]).status_code == 200
        _wait(h)
        assert poll(h, start["device_code"], headers={"X-Brutor-Client": CLI_CLIENT, **forged}).status_code == 200
        (issued,) = audit_rows(h, "admin_device_authorization_issued")
        assert issued.channel == "cli"

    def test_a_bearer_session_beside_the_device_code_does_not_make_it_api_token(self, h):
        """The credential is the device code: a session token the poll also
        presents is not what the session was issued through."""
        start = start_device(h)
        assert _approve(h, start["user_code"]).status_code == 200
        _wait(h)
        r = poll(h, start["device_code"], headers={**h.headers("t1"), "X-Brutor-Client": CLI_CLIENT})
        assert r.status_code == 200, r.text
        (issued,) = audit_rows(h, "admin_device_authorization_issued")
        assert (issued.channel, issued.admin_id) == ("cli", _admin_id(h, "admin_t1"))

    def test_an_approval_that_can_no_longer_issue_is_recorded_as_refused(self, h):
        add_admin(h, "t1", "leaver", ["admin:audit:read"])
        start = start_device(h, host_label="ops-01")
        browser, csrf = console_sign_in(h, "leaver")
        browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        _deactivate(h, "leaver")
        _wait(h)
        assert code_of(poll(h, start["device_code"])) == "access_denied"
        assert audit_rows(h, "admin_device_authorization_issued") == []
        (refused,) = audit_rows(h, "admin_device_authorization_issue_refused")
        assert (refused.channel, refused.client, refused.success) == ("cli", CLI_CLIENT, False)
        assert refused.admin_id == _admin_id(h, "leaver")
        assert refused.resource_type == "device_authorization"
        assert refused.details["reason"] == "approver_inactive"
        assert refused.details["host_label"] == "ops-01"
        assert "device_code" not in str(refused.details)

    def test_an_approver_who_lost_what_was_granted_is_recorded_as_refused(self, h):
        add_admin(h, "t1", "shrinking", ["admin:audit:read", "service_account:read"])
        start = start_device(h, scope=["service_account:read"])
        browser, csrf = console_sign_in(h, "shrinking")
        browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        from app.database.models.admin import TenantRole, TenantRolePermission

        s = h.Factory()
        try:
            role = s.query(TenantRole).filter(TenantRole.name == "role-shrinking").one()
            s.query(TenantRolePermission).filter(TenantRolePermission.role_id == role.id).delete()
            s.commit()
        finally:
            s.close()
        _wait(h)
        assert code_of(poll(h, start["device_code"])) == "access_denied"
        (refused,) = audit_rows(h, "admin_device_authorization_issue_refused")
        assert (refused.channel, refused.success, refused.details["reason"]) == ("cli", False, "scope_lost")

    def test_waiting_polls_and_expiry_leave_no_row(self, h):
        """Before an approval nobody is attributable: pending, slow-down and
        expiry are the client's answers, not trail rows."""
        start = start_device(h)
        poll(h, start["device_code"])
        poll(h, start["device_code"])
        _set_all(h, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        poll(h, start["device_code"])
        s = h.Factory()
        try:
            from app.database.models.admin import TenantAdminAuditLog

            assert s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action.like("admin_device_authorization%")).count() == 0
        finally:
            s.close()


class TestGuessingUserCodes:
    @pytest.fixture()
    def limited(self, monkeypatch):
        harness = build(monkeypatch, limited=True)
        yield harness
        harness.close()

    def test_wrong_codes_are_limited_per_account_and_audited(self, limited):
        h = limited
        start_device(h)
        browser, csrf = console_sign_in(h)
        answers = [browser.get(f"{DEVICE}/BCDF-{guess}").status_code
                   for guess in ("GHJK", "GHJL", "GHJM", "GHJN", "GHJP", "GHJQ", "GHJR", "GHJS", "GHJT", "GHJV",
                                 "GHJW", "GHJX")]
        assert answers[:10] == [404] * 10
        assert answers[10:] == [429, 429]
        refused = audit_rows(h, "admin_device_authorization_code_refused")
        assert len(refused) == 10 and all(r.success is False and r.channel == "console" for r in refused)

    def test_the_right_code_after_the_limit_is_refused_too(self, limited):
        h = limited
        start = start_device(h)
        browser, csrf = console_sign_in(h)
        for _ in range(10):
            browser.get(f"{DEVICE}/BCDF-GHJK")
        r = browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf)
        assert r.status_code == 429
        assert _rows(h)[0].status == "pending"

    def test_starting_is_limited_per_address(self, limited):
        h = limited
        answers = [h.client.post(DEVICE, json={}).status_code for _ in range(21)]
        assert answers[:20] == [200] * 20 and answers[20] == 429

    def test_the_code_space_outlasts_the_limit(self):
        """Ten guesses per account each fifteen minutes, against 20^8 codes
        that live ten minutes: the chance of hitting a given code in its
        lifetime is about 4e-10."""
        space = len(endpoint.USER_CODE_ALPHABET) ** endpoint.USER_CODE_LENGTH
        assert space > 2.5e10
        assert 10 / space < 1e-9
