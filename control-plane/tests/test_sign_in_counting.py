# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a wrong password costs on the password step of a sign-in, and what it
does not (security).

`login_tenant_admin` once counted a wrong password with a flush and then
refused by raising, which rolled the count back: it never reached the
database. Five wrong passwords then locked the account for fifteen minutes,
which let anyone who could reach the form keep the administrator out. Wrong
answers no longer lock an account (`app/core/admin_user/lockout.py`); what
this file holds, through the real route (`POST /v1/admin/users/tenant/login`;
the system administrator's route in
`enterprise/tests/test_system_sign_in_counting.py`):

  * a wrong password is counted on the row (`failed_login_attempts`), and the
    count survives the refusal; it never locks the account;
  * a completed sign-in clears it; one account's count does not touch
    another's; an unknown name creates no row;
  * a deactivated account refuses the right password, and the stored hash
    is not even looked at;
  * unknown user, wrong password and a deactivated account answer the same
    status and body, and each costs exactly one
    bcrypt verification;
  * a wrong CURRENT password on `change-password` is counted the same way and
    never locks.

(The backoff, the proof of work and the rate limits that took the lock's
place are held in `tests/test_sign_in_guard.py`.)
"""

from __future__ import annotations

import itertools

import bcrypt
import pytest
from starlette.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_me_router
from app.core.admin_user import lockout
from app.database.models.admin import TenantAdmin
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness, throwaway_pg_database

LOGIN = "/v1/admin/users/tenant/login"
USER = "admin_t1"
WRONG = "Wrong-password-1!"
_ADDRESSES = itertools.count(1)


@pytest.fixture()
def h(tmp_path):
    """NOT the harness's default database. That one is a single in-memory
    SQLite connection shared by every session, so the audit trail's own
    commit (a failed sign-in is audited) also commits whatever the request's
    session had flushed — which is how a lost failure count once passed every
    test: there, the count survived the rollback. A file database (or
    Postgres, with BRUTOR_PG_TESTS=1) gives each session its own connection,
    as a server has."""
    for url in throwaway_pg_database("fx_auth_sign_in_counting"):
        harness = build_admin_harness(
            [create_me_router()], logger_name="sign-in-counting",
            database_url=url or f"sqlite:///{tmp_path / 'counting.db'}?timeout=0.05",
        )
        yield harness
        harness.close()


def _sign_in(h, password=PASSWORD, username=USER, tenant="t1"):
    """From an address of its own each time: the backoff of one address is
    `test_sign_in_guard.py`'s, not this file's."""
    n = next(_ADDRESSES)
    client = TestClient(h.app, client=(f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}", 40000))
    return client.post(LOGIN, json={"username": username, "password": password, "tenant_id": tenant})


def _row(h, username=USER):
    s = h.Factory()
    try:
        row = s.query(TenantAdmin).filter(TenantAdmin.username == username).one()
        # (the count, whether the account is stopped: deactivated)
        return row.failed_login_attempts, not row.is_active
    finally:
        s.close()


def _set(h, username=USER, **values):
    def fn(s):
        row = s.query(TenantAdmin).filter(TenantAdmin.username == username).one()
        for k, v in values.items():
            setattr(row, k, v)
    h.seed(fn)


def test_a_wrong_password_is_counted_and_the_count_survives_the_refusal(h):
    for expected in (1, 2, 3):
        assert _sign_in(h, WRONG).status_code == 401
        assert _row(h) == (expected, False)


def test_wrong_passwords_never_lock_the_account(h):
    for _ in range(lockout.POW_THRESHOLD - 1):
        assert _sign_in(h, WRONG).status_code == 401
    assert _row(h) == (lockout.POW_THRESHOLD - 1, False)
    assert _sign_in(h).status_code == 200


def test_a_successful_sign_in_resets_the_count(h):
    for _ in range(3):
        _sign_in(h, WRONG)
    assert _row(h)[0] == 3
    assert _sign_in(h).status_code == 200
    assert _row(h) == (0, False)


def test_a_deactivated_account_refuses_the_right_password(h):
    _set(h, is_active=False)
    wrong = _sign_in(h, WRONG)
    right = _sign_in(h)
    assert (right.status_code, right.json()) == (wrong.status_code, wrong.json()) == (401, wrong.json())
    assert "access_token" not in right.text and _row(h)[1] is True


def test_deactivation_is_looked_at_before_the_password(h, monkeypatch):
    """A deactivated account's stored hash is never compared with what was
    sent: the one verification a refusal costs is against the placeholder
    hash."""
    _set(h, is_active=False)
    s = h.Factory()
    stored = s.query(TenantAdmin).filter(TenantAdmin.username == USER).one().password_hash.encode()
    s.close()
    seen = []
    real = bcrypt.checkpw
    monkeypatch.setattr(bcrypt, "checkpw", lambda pw, hashed: seen.append(hashed) or real(pw, hashed))
    assert _sign_in(h).status_code == 401
    assert len(seen) == 1 and stored not in seen


def test_clearing_ends_the_count(h):
    from app.core.admin_user.services.unified_auth_service import UnifiedAuthService

    for _ in range(3):
        _sign_in(h, WRONG)

    def clear(s):
        row = s.query(TenantAdmin).filter(TenantAdmin.username == USER).one()
        assert UnifiedAuthService().clear_failed_sign_ins(row.id, "tenant", tenant_id="t1", db=s)
    h.seed(clear)
    assert _row(h) == (0, False)
    assert _sign_in(h).status_code == 200


def test_every_refusal_answers_the_same(h):
    """Unknown user, unknown tenant, wrong password, deactivated (with the
    right password or a wrong one): one status, one body. Nothing says which it was, or that the
    user exists."""
    answers = {
        "unknown user": _sign_in(h, WRONG, username="nobody-of-that-name"),
        "unknown tenant": _sign_in(h, WRONG, tenant="no-such-tenant"),
        "wrong password": _sign_in(h, WRONG),
    }
    _set(h, "admin_t2", is_active=False)
    answers["deactivated, wrong password"] = _sign_in(h, WRONG, username="admin_t2", tenant="t2")
    answers["deactivated, right password"] = _sign_in(h, username="admin_t2", tenant="t2")
    seen = {(r.status_code, r.text) for r in answers.values()}
    assert seen == {(401, '{"detail":"Invalid credentials"}')}, {k: (r.status_code, r.text) for k, r in answers.items()}
    headers = {tuple(sorted(k.lower() for k in r.headers)) for r in answers.values()}
    assert len(headers) == 1, headers


@pytest.mark.parametrize("case", ["unknown user", "wrong password", "deactivated", "right password"])
def test_every_sign_in_costs_one_password_verification(h, monkeypatch, case):
    """The time a refusal takes is one bcrypt verification whatever the
    reason, the same as an accepted password."""
    if case == "deactivated":
        _set(h, is_active=False)
    calls = []
    real = bcrypt.checkpw
    monkeypatch.setattr(bcrypt, "checkpw", lambda pw, hashed: calls.append(hashed[:7]) or real(pw, hashed))
    if case == "unknown user":
        r = _sign_in(h, WRONG, username="nobody-of-that-name")
    elif case == "right password":
        r = _sign_in(h)
    else:
        r = _sign_in(h, WRONG)
    assert r.status_code == (200 if case == "right password" else 401)
    s = h.Factory()
    stored_cost = s.query(TenantAdmin).filter(TenantAdmin.username == USER).one().password_hash.encode()[:7]
    s.close()
    assert calls == [stored_cost]


def test_one_accounts_failures_do_not_touch_another(h):
    for _ in range(4):
        _sign_in(h, WRONG)
    assert _row(h, "admin_t2") == (0, False)
    assert _sign_in(h, username="admin_t2", tenant="t2").status_code == 200


def test_an_unknown_user_creates_no_row_and_no_count(h):
    for _ in range(4):
        assert _sign_in(h, WRONG, username="nobody-of-that-name").status_code == 401
    s = h.Factory()
    try:
        assert s.query(TenantAdmin).filter(TenantAdmin.username == "nobody-of-that-name").count() == 0
        assert {r.failed_login_attempts for r in s.query(TenantAdmin).all()} == {0}
    finally:
        s.close()


# ---------------------------------------------------------------------------
# The other route that verifies a password: change-password (signed in)
# ---------------------------------------------------------------------------

CHANGE = "/v1/admin/users/me/change-password"


def test_a_wrong_current_password_counts_and_never_locks(h):
    headers = h.headers("t1")
    body = {"current_password": WRONG, "new_password": "Another-Secret-9!"}
    for expected in range(1, 7):
        r = h.client.post(CHANGE, json=body, headers=headers)
        assert r.status_code == 401, r.text
        assert _row(h) == (expected, False)
    r = h.client.post(CHANGE, json={"current_password": PASSWORD, "new_password": "Another-Secret-9!"}, headers=headers)
    assert r.status_code == 200, r.text
    assert _row(h) == (0, False)


def test_to_dict_reports_the_failed_sign_ins():
    row = TenantAdmin(
        id="a", tenant_id="t1", role_id="r", username="u", email="u@x.invalid", password_hash="x",
        is_active=True, failed_login_attempts=9,
    )
    assert row.to_dict()["failed_sign_ins"] == 9 and "is_locked" not in row.to_dict()
