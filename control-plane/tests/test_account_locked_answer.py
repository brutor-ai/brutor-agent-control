# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a 423 says, and that the OpenAPI document declares it.

Wrong answers never lock an account (`app/core/admin_user/lockout.py`), and
there is no other lock: a 423 has one cause, said in words and in the code a
client keys on, as every coded refusal does (`app/core/refusal.py`):

    {"detail": {"code": "deactivated", "message": "<an administrator must reactivate it>"}}

The routes that answer 423: the second step of a sign-in
(`/admin/users/login/2fa`), the forced enrolment (`.../enroll/setup`,
`.../enroll/verify`) and `/admin/users/me/change-password`. Each declares it.
"""

from __future__ import annotations

import pyotp
import pytest

from app.core import account_lock
from app.database.models.admin import TenantAdmin
from tests.admin_endpoint_harness import PASSWORD
from tests.test_mfa_policy_enforcement import (
    ENROLL_SETUP,
    ENROLL_VERIFY,
    LOGIN_2FA,
    bearer,
    give_2fa,
    harness_with,
    password_login,
    session_token,
)

CHANGE = "/v1/admin/users/me/change-password"
OLD_TEXT = "Contact an administrator"


@pytest.fixture()
def h():
    yield from harness_with()


def _set(h, **values):
    def fn(s):
        s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").update(values)
    h.seed(fn)


def _second_step(h):
    """A 2FA sign-in stopped after the password: (temp token, secret)."""
    secret = give_2fa(h, "admin_t1")
    r = password_login(h)
    assert r.status_code == 200 and r.json().get("requires_2fa") is True, r.text
    return r.json()["temp_token"], secret


def test_the_reason_is_this_one():
    assert account_lock.REASONS == ("deactivated",)


def test_a_deactivated_account_says_so(h):
    token, secret = _second_step(h)
    _set(h, is_active=False)
    r = h.client.post(LOGIN_2FA, json={"temp_token": token, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 423, r.text
    body = r.json()["detail"]
    assert body["code"] == "deactivated"
    assert "deactivated" in body["message"]
    assert "locked" not in body["message"]


def test_wrong_codes_never_answer_423(h):
    token, _secret = _second_step(h)
    codes = [h.client.post(LOGIN_2FA, json={"temp_token": token, "code": "000000"}).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_wrong_current_passwords_never_answer_423(h):
    headers = bearer(session_token(h))
    body = {"current_password": "Wrong-password-1!", "new_password": "Another-Secret-9!"}
    codes = {h.client.post(CHANGE, json=body, headers=headers).status_code for _ in range(8)}
    assert codes == {401}
    assert PASSWORD not in h.client.post(CHANGE, json=body, headers=headers).text


def test_a_423_is_a_coded_refusal_and_needs_no_handler_of_its_own():
    """The default answer of an `HTTPException` sends it: no application
    has to install anything for a 423 to carry its code."""
    from app.core.refusal import Refusal

    refused = account_lock.AccountLocked("deactivated")
    assert isinstance(refused, Refusal)
    assert refused.detail["code"] == "deactivated"


# ---------------------------------------------------------------------------
# The OpenAPI document declares it
# ---------------------------------------------------------------------------

ANSWER_423 = [
    ("post", LOGIN_2FA),
    ("post", ENROLL_SETUP),
    ("post", ENROLL_VERIFY),
    ("post", CHANGE),
]


@pytest.fixture(scope="module")
def document():
    for harness in harness_with():
        yield harness.app.openapi()


@pytest.mark.parametrize("method,path", ANSWER_423)
def test_the_operations_that_answer_423_declare_it(document, method, path):
    responses = document["paths"][path][method]["responses"]
    assert "423" in responses, sorted(responses)
    schema = responses["423"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "#/components/schemas/AccountLockedResponse"}


def test_the_declared_body_is_the_one_that_is_sent(document):
    schema = document["components"]["schemas"]["AccountLockedResponse"]
    assert set(schema["properties"]) == {"detail"}
    detail = document["components"]["schemas"]["AccountLockedDetail"]
    assert set(detail["properties"]) == {"code", "message"}
    code = detail["properties"]["code"]
    # One reason: a constant (a JSON schema `const`), not an enum of one.
    assert code.get("enum", [code.get("const")]) == list(account_lock.REASONS)
    assert set(detail["required"]) == {"code", "message"}


def test_change_password_declares_its_other_refusals(document):
    responses = document["paths"][CHANGE]["post"]["responses"]
    assert {"200", "400", "401", "422", "423"} <= set(responses)


def test_the_clearing_route_declares_what_it_answers(document):
    responses = document["paths"]["/v1/admin/users/tenant/{admin_id}/failed-sign-ins"]["delete"]["responses"]
    assert set(responses) == {"200", "401", "403", "404", "422"}
    assert responses["200"]["content"]["application/json"]["schema"] == {"$ref": "#/components/schemas/AdminResponse"}
