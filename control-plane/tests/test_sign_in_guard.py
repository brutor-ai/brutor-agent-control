# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What protects an administrator's sign-in, through the real routes
(`app/core/admin_user/lockout.py`, `app/middleware/rate_limit.py`).

Wrong answers never lock an account any more: five wrong passwords from
anyone who could reach the form used to keep the administrator out. Instead:

  * the password step is rate limited per address (429 `rate_limited`, with
    `Retry-After`);
  * an address that keeps sending wrong passwords for one account waits a
    growing time before its next try for that account (429
    `sign_in_backoff`); another address does not;
  * after `POW_THRESHOLD` wrong answers for an account, every sign-in of it
    must carry a solved proof of work (428 `proof_of_work_required`); a
    name that does not exist is answered exactly alike; a challenge is
    bound to its account and good once;
  * the right password with a good proof signs in, from anywhere, however
    many wrong ones came before;
  * the second step, the current password and the 2FA changes are rate
    limited per account;
  * an administrator's name is matched without regard to case.
"""

from __future__ import annotations

import hashlib

import pyotp
import pytest
from starlette.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_me_router, create_mfa_router
from app.core.admin_user import lockout
from app.core.refusal import detail_problems
from app.database.models.admin import TenantAdmin
from app.services.mfa.totp_service import seal_totp_secret
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

LOGIN = "/v1/admin/users/tenant/login"
WRONG = "Wrong-password-1!"


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_me_router(), create_mfa_router(), create_2fa_login_router()], logger_name="sign-in-guard"
    )
    yield harness
    harness.close()


def _from(h, ip: str) -> TestClient:
    return TestClient(h.app, client=(ip, 50000))


def _sign_in(client, username="admin_t1", password=PASSWORD, tenant="t1", proof=None):
    body = {"username": username, "password": password, "tenant_id": tenant}
    if proof is not None:
        body["proof_of_work"] = proof
    return client.post(LOGIN, json=body)


def _answer(refusal) -> dict:
    detail = refusal.json()["detail"]
    return {"challenge": detail["challenge"], "nonce": lockout.solve(detail["challenge"], detail["difficulty_bits"])}


def _not_an_answer(refusal) -> dict:
    """A nonce that does not answer the challenge. A fixed one would answer
    about one challenge in 2**bits (one in 256 at the tests' 8 bits)."""
    detail = refusal.json()["detail"]
    challenge, bits = detail["challenge"], detail["difficulty_bits"]
    nonce = next(
        n for n in (f"wrong-{i}" for i in range(1000))
        if lockout.leading_zero_bits(hashlib.sha256(f"{challenge}:{n}".encode()).digest()) < bits
    )
    return {"challenge": challenge, "nonce": nonce}


@pytest.fixture(autouse=True)
def _cheap_work(monkeypatch):
    # The real difficulty costs a second; the rule is the same at 8 bits.
    monkeypatch.setattr(lockout, "POW_BASE_BITS", 8, raising=False)
    monkeypatch.setattr(lockout, "POW_MAX_BITS", 10, raising=False)


def _fail_from_many_addresses(h, n, username="admin_t1"):
    for i in range(n):
        r = _sign_in(_from(h, f"192.0.2.{i + 10}"), username=username, password=WRONG)
        assert r.status_code in (401, 428), r.text


class TestNoLock:
    def test_many_wrong_passwords_do_not_lock_the_account(self, h):
        _fail_from_many_addresses(h, 12)
        r = _sign_in(_from(h, "198.51.100.1"))
        assert r.status_code == 428, r.text
        r = _sign_in(_from(h, "198.51.100.1"), proof=_answer(r))
        assert r.status_code == 200, r.text
        s = h.Factory()
        try:
            row = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one()
            assert (row.is_active, row.failed_login_attempts) == (True, 0)
        finally:
            s.close()

    def test_a_completed_sign_in_forgets_the_count(self, h):
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD)
        first = _sign_in(_from(h, "198.51.100.2"))
        assert _sign_in(_from(h, "198.51.100.2"), proof=_answer(first)).status_code == 200
        assert _sign_in(_from(h, "198.51.100.3")).status_code == 200


class TestProofOfWork:
    def test_below_the_threshold_no_work_is_asked(self, h):
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD - 1)
        assert _sign_in(_from(h, "198.51.100.4")).status_code == 200

    def test_at_the_threshold_the_answer_is_a_coded_428_with_a_challenge(self, h):
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD)
        r = _sign_in(_from(h, "198.51.100.5"))
        assert r.status_code == 428
        detail = r.json()["detail"]
        assert detail["code"] == "proof_of_work_required" and detail_problems(detail) == []
        assert detail["algorithm"] == "sha256-leading-zero-bits" and detail["difficulty_bits"] >= 8

    def test_an_unknown_name_is_answered_alike(self, h):
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD, username="nobody_here")
        r = _sign_in(_from(h, "198.51.100.6"), username="nobody_here")
        assert r.status_code == 428
        r = _sign_in(_from(h, "198.51.100.6"), username="nobody_here", proof=_answer(r))
        assert r.status_code == 401

    def test_a_wrong_nonce_a_foreign_challenge_and_a_reused_one_are_refused(self, h):
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD)
        _fail_from_many_addresses(h, lockout.POW_THRESHOLD, username="someone_else")
        c = _from(h, "198.51.100.7")
        mine = _sign_in(c)
        foreign = _sign_in(c, username="someone_else")
        # A nonce that does not answer.
        assert _sign_in(c, proof=_not_an_answer(mine)).status_code == 428
        # Another account's challenge.
        assert _sign_in(c, proof=_answer(foreign)).status_code == 428
        # A tampered difficulty.
        body, mac = mine.json()["detail"]["challenge"].rsplit(".", 1)
        assert _sign_in(c, proof={"challenge": body[:-2] + "AA." + mac, "nonce": "0"}).status_code == 428
        good = _answer(mine)
        assert _sign_in(c, password=WRONG, proof=good).status_code == 401
        # Good once.
        assert _sign_in(c, proof=good).status_code == 428


class TestBackoff:
    def test_one_address_waits_and_another_does_not(self, h):
        attacker = _from(h, "203.0.113.50")
        for _ in range(lockout.BACKOFF_FREE):
            assert _sign_in(attacker, password=WRONG).status_code == 401
        r = _sign_in(attacker)
        assert r.status_code == 429
        assert r.json()["detail"]["code"] == "sign_in_backoff" and int(r.headers["Retry-After"]) >= 1
        assert _sign_in(_from(h, "203.0.113.51")).status_code == 200


class TestRateLimits:
    def test_the_password_step_is_limited_per_address(self, h):
        c = _from(h, "203.0.113.60")
        codes = [_sign_in(c, username=f"user_{i}", password=WRONG).status_code for i in range(21)]
        assert codes[:20] == [401] * 20
        assert codes[20] == 429
        r = _sign_in(c)
        assert r.json()["detail"]["code"] == "rate_limited" and int(r.headers["Retry-After"]) > 0
        # Another address is not limited.
        assert _sign_in(_from(h, "203.0.113.61")).status_code == 200

    def test_the_current_password_is_limited_per_account(self, h):
        headers = h.headers("t1")
        codes = [
            h.client.post(
                "/v1/admin/users/me/change-password",
                headers=headers,
                json={"current_password": WRONG, "new_password": "Another-password-9!"},
            ).status_code
            for _ in range(11)
        ]
        assert codes == [401] * 10 + [429]

    def test_the_second_step_is_limited_per_account(self, h):
        secret = pyotp.random_base32()

        def enrol(s):
            row = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t2").one()
            row.totp_secret = seal_totp_secret(row, secret)
            row.totp_enabled = True

        h.seed(enrol)
        c = _from(h, "203.0.113.70")
        token = _sign_in(c, username="admin_t2", tenant="t2").json()["temp_token"]
        codes = [
            c.post("/v1/admin/users/login/2fa", json={"temp_token": token, "code": "000000"}).status_code
            for _ in range(6)
        ]
        assert codes == [401] * 5 + [429]


class TestCaseBlindNames:
    def test_any_case_signs_in(self, h):
        assert _sign_in(_from(h, "203.0.113.80"), username="ADMIN_T1").status_code == 200
        assert _sign_in(_from(h, "203.0.113.81"), username=" Admin_T1 ").status_code == 200
