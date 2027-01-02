# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
One answer model for every sign-in step, and no member lost on any path.

`SignInResponse` is the declared answer of the password step, the code step
and the enrolment at sign-in. A response model strips what it does not
declare, so each path is driven through the real route and the handler's own
dictionary is compared with what was served (`assert_every_answer_kept`),
and the served body with the operation's schema (`assert_answer_declared`):

* password step: a Console session, a CLI session, a second factor owed and
  an enrolment owed, each asked for a Console and a CLI session;
* code step: a Console session and a CLI session;
* enrolment at sign-in: a Console session and a CLI session;
* a browser: the password step and the code step (no token in the body).

The system administrator's paths are in
`enterprise/tests/test_system_sign_in_answers.py`. No test prints a token.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.database.models.tenant import Tenant
from tests.admin_endpoint_harness import PASSWORD
from tests.cli_session_harness import CLI_CLIENT, CONSOLE, LOGIN, Clock, build, code, enable_totp
from tests.principal_matrix import community_principals
from tests.response_fidelity import (
    assert_answer_declared,
    assert_every_answer_kept,
    assert_says_who_operates,
    assert_the_restored_session_says_the_same,
    served_answers,
)

LOGIN_2FA = "/v1/admin/users/login/2fa"
ENROLL_SETUP = "/v1/admin/users/login/2fa/enroll/setup"
ENROLL_VERIFY = "/v1/admin/users/login/2fa/enroll/verify"
CREDENTIALS = {"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}
CLI = {"client_kind": "cli", "host_label": "build-host"}

#: What a CLI session's answer carries beyond a Console session's.
CLI_MEMBERS = {"session_id", "session_expires_at", "idle_timeout_seconds", "scope"}


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch)
    yield harness
    harness.close()


@pytest.fixture()
def clock(monkeypatch):
    return Clock(monkeypatch)


def _kept_and_declared(h, rec, path, body):
    assert_every_answer_kept(rec)
    assert_answer_declared(h.app, "POST", path, body)


def _post(h, path, body):
    with served_answers() as rec:
        r = h.client.post(path, json=body, headers={"X-Brutor-Client": CLI_CLIENT})
    assert r.status_code == 200, r.text
    _kept_and_declared(h, rec, path, r.json())
    assert_says_who_operates(r.json(), "tenant")
    return r.json()


# --------------------------------------------------------------------------
# the password step
# --------------------------------------------------------------------------


def test_a_console_session_of_the_password_step_keeps_every_member(h):
    body = _post(h, LOGIN, CREDENTIALS)
    assert body["access_token"] and body["session_kind"] == "console"
    assert body["admin"]["username"] == "admin_t1" and body["tenant_id"] == "t1"
    assert not CLI_MEMBERS & set(body)


def test_a_cli_session_of_the_password_step_keeps_every_member(h):
    body = _post(h, LOGIN, {**CREDENTIALS, **CLI})
    assert body["access_token"].startswith("bcs_") and body["session_kind"] == "cli"
    assert CLI_MEMBERS <= set(body)
    # Every permission the person holds: null, present, not absent.
    assert body["scope"] is None
    assert body["idle_timeout_seconds"] == 8 * 3600
    assert body["tenant_display_name"] and "password_change_required" in body


def test_a_narrowed_cli_session_answers_its_scope(h):
    body = _post(h, LOGIN, {**CREDENTIALS, **CLI, "read_only": True})
    assert isinstance(body["scope"], list) and body["scope"]
    assert set(body["scope"]) <= set(body["admin"]["permissions"])


#: How the person can go on (`mfa.with_ways`).
WAYS = {"second_factors", "passkeys_at", "passkeys_only"}


@pytest.mark.parametrize("asked", [{}, CLI], ids=["console", "cli"])
def test_a_second_factor_owed_keeps_every_member(h, asked):
    enable_totp(h)
    body = _post(h, LOGIN, {**CREDENTIALS, **asked})
    assert set(body) == {"requires_2fa", "temp_token", "admin_type", "tenant_id", "tenant_display_name", "admin", *WAYS}


@pytest.mark.parametrize("asked", [{}, CLI], ids=["console", "cli"])
def test_an_enrolment_owed_keeps_every_member(h, asked):
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "required_all"}))
    body = _post(h, LOGIN, {**CREDENTIALS, **asked})
    assert set(body) == {
        "requires_2fa_enrollment", "enroll_with", "temp_token", "admin_type", "tenant_id", "tenant_display_name", "admin",
    }


# --------------------------------------------------------------------------
# the code step
# --------------------------------------------------------------------------


def test_a_console_session_of_the_code_step_keeps_every_member(h, clock):
    secret = enable_totp(h)
    challenge = h.client.post(LOGIN, json=CREDENTIALS).json()
    body = _post(h, LOGIN_2FA, {"temp_token": challenge["temp_token"], "code": code(secret, clock)})
    assert body["token"] and body["session_kind"] == "console"
    assert "access_token" not in body and not CLI_MEMBERS & set(body)


def test_a_cli_session_of_the_code_step_keeps_every_member(h, clock):
    secret = enable_totp(h)
    challenge = h.client.post(LOGIN, json={**CREDENTIALS, **CLI}).json()
    body = _post(h, LOGIN_2FA, {"temp_token": challenge["temp_token"], "code": code(secret, clock)})
    assert body["access_token"].startswith("bcs_") and body["session_kind"] == "cli"
    assert CLI_MEMBERS <= set(body) and body["token_type"] == "bearer" and body["expires_in"] > 0
    assert body["admin"]["username"] == "admin_t1" and body["tenant_id"] == "t1"


# --------------------------------------------------------------------------
# the enrolment at sign-in
# --------------------------------------------------------------------------


@pytest.mark.parametrize("asked,kind", [({}, "console"), (CLI, "cli")], ids=["console", "cli"])
def test_the_enrolment_keeps_every_member_and_its_recovery_codes(h, clock, asked, kind):
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "required_all"}))
    temp = h.client.post(LOGIN, json={**CREDENTIALS, **asked}).json()["temp_token"]
    setup = h.client.post(ENROLL_SETUP, json={"temp_token": temp})
    assert setup.status_code == 200, setup.text
    import pyotp

    first = pyotp.TOTP(setup.json()["secret"]).at(clock.now)
    body = _post(h, ENROLL_VERIFY, {"temp_token": temp, "code": first})
    assert body["session_kind"] == kind and body["recovery_codes"]
    assert body["access_token"].startswith("bcs_") == (kind == "cli")
    assert (CLI_MEMBERS <= set(body)) == (kind == "cli")


# --------------------------------------------------------------------------
# a browser
# --------------------------------------------------------------------------


def test_a_browser_answer_is_declared_and_carries_no_token(h, clock):
    browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
    r = browser.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["csrf_token"] and body["session_expires_at"] and body["session_kind"] == "console"
    assert not {"access_token", "token", "temp_token"} & set(body)
    assert_answer_declared(h.app, "POST", LOGIN, body)
    assert_says_who_operates(body, "tenant")
    # The same browser's session, restored.
    assert_the_restored_session_says_the_same(browser, body)

    secret = enable_totp(h)
    browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
    challenge = browser.post(LOGIN, json=CREDENTIALS)
    assert challenge.json()["requires_2fa"] is True and "temp_token" not in challenge.json()
    assert_answer_declared(h.app, "POST", LOGIN, challenge.json())
    done = browser.post(LOGIN_2FA, json={"code": code(secret, clock)})
    assert done.status_code == 200, done.text
    assert done.json()["csrf_token"] and not {"access_token", "token"} & set(done.json())
    assert_answer_declared(h.app, "POST", LOGIN_2FA, done.json())
    assert_says_who_operates(done.json(), "tenant")


def test_where_there_is_no_system_administrator_the_tenants_administrator_is_the_operator(h):
    with community_principals():
        browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        body = browser.post(LOGIN, json=CREDENTIALS).json()
        assert body["admin"]["is_installation_operator"] is True
        assert body["admin"]["installation_has_system_admin"] is False
        assert_the_restored_session_says_the_same(browser, body)


def test_the_answer_model_declares_the_members_of_every_step(h):
    """The schema itself: a member a step may carry is declared, so the
    generated clients (the CLI, the Console) type it."""
    from tests.response_fidelity import answer_schema

    document, schema = answer_schema(h.app, "POST", LOGIN)
    ref = schema.get("$ref", "")
    declared = set(document["components"]["schemas"][ref.rsplit("/", 1)[-1]]["properties"])
    assert {
        "access_token", "token", "token_type", "expires_in", "session_kind", "session_id",
        "session_expires_at", "idle_timeout_seconds", "scope", "requires_2fa", "requires_2fa_enrollment",
        "temp_token", "admin_type", "tenant_id", "tenant_display_name", "password_change_required",
        "recovery_codes", "admin", "csrf_token",
    } <= declared
    for path in (LOGIN_2FA, ENROLL_VERIFY):
        assert answer_schema(h.app, "POST", path)[1] == schema
