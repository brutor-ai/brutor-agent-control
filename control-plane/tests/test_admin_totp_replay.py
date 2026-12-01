# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's TOTP code is good once (RFC 6238 §5.2, R2-rv2-3): the
time step of the last code accepted is kept on the account
(`totp_last_step`), and a code of that step or an earlier one is refused,
on every second step (sign-in, enrolment, disabling 2FA, new recovery
codes). Someone who saw a code (a screen share, shoulder-surfing, a relayed
phish) cannot use it again within its window of about 90 seconds.
"""

from __future__ import annotations

import time

import pyotp
import pytest
from starlette.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_me_router, create_mfa_router
from app.database.models.admin import TenantAdmin
from app.services.mfa.totp_service import seal_totp_secret, verify_sealed_totp_code
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

LOGIN = "/v1/admin/users/tenant/login"


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_me_router(), create_mfa_router(), create_2fa_login_router()], logger_name="totp-replay"
    )
    yield harness
    harness.close()


def _enrol(h, username="admin_t1") -> str:
    secret = pyotp.random_base32()

    def enrol(s):
        row = s.query(TenantAdmin).filter(TenantAdmin.username == username).one()
        row.totp_secret = seal_totp_secret(row, secret)
        row.totp_enabled = True

    h.seed(enrol)
    return secret


def _with_row(h, fn, username="admin_t1"):
    s = h.Factory()
    try:
        row = s.query(TenantAdmin).filter(TenantAdmin.username == username).one()
        out = fn(s, row)
        s.commit()
        return out
    finally:
        s.close()


def test_a_code_is_good_once(h):
    secret = _enrol(h)
    now = time.time()
    code = pyotp.TOTP(secret).at(now)
    assert _with_row(h, lambda s, row: verify_sealed_totp_code(row, code, s, now=now))
    assert not _with_row(h, lambda s, row: verify_sealed_totp_code(row, code, s, now=now)), "replayed"
    # Still refused while it is inside its window.
    assert not _with_row(h, lambda s, row: verify_sealed_totp_code(row, code, s, now=now + 30))


def test_an_earlier_steps_code_is_refused_after_a_later_one(h):
    secret = _enrol(h)
    now = time.time()
    totp = pyotp.TOTP(secret)
    current, previous = totp.at(now), totp.at(now - 30)
    assert _with_row(h, lambda s, row: verify_sealed_totp_code(row, current, s, now=now))
    assert not _with_row(h, lambda s, row: verify_sealed_totp_code(row, previous, s, now=now))
    # The next step's code is a new code.
    following = totp.at(now + 30)
    assert _with_row(h, lambda s, row: verify_sealed_totp_code(row, following, s, now=now + 30))


def test_a_wrong_code_records_nothing(h):
    secret = _enrol(h)
    now = time.time()
    assert not _with_row(h, lambda s, row: verify_sealed_totp_code(row, "000000" if pyotp.TOTP(secret).at(now) != "000000" else "111111", s, now=now))
    assert _with_row(h, lambda s, row: row.totp_last_step) is None
    assert _with_row(h, lambda s, row: verify_sealed_totp_code(row, pyotp.TOTP(secret).at(now), s, now=now))


def test_the_sign_in_second_step_refuses_a_replayed_code(h):
    secret = _enrol(h)
    code = pyotp.TOTP(secret).now()

    def second_step(ip):
        c = TestClient(h.app, client=(ip, 50000))
        token = c.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}).json()[
            "temp_token"
        ]
        return c.post("/v1/admin/users/login/2fa", json={"temp_token": token, "code": code})

    first = second_step("203.0.113.90")
    assert first.status_code == 200, first.text
    again = second_step("203.0.113.91")
    assert again.status_code == 401, again.text
