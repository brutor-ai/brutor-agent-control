# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a browser is answered when an administrator's session starts and when
it is restored, recorded for the Admin Console.

The console's tests show each page to each kind of administrator. They take
the administrator from these records, so a member the server does not send is
one the console's tests do not have either. (They used to write the
administrator by hand, with `is_installation_operator` on it; no sign-in
answer carried it, and a freshly signed-in system administrator was told that
the log is for the system administrator.)

`tests/test_recorded_session_answers.py` holds the Community record and
`enterprise/tests/test_recorded_session_answers.py` the Enterprise one. To
write them again after an intended change:

    BRUTOR_UPDATE_SESSION_ANSWERS=1 pytest tests/test_recorded_session_answers.py \\
        enterprise/tests/test_recorded_session_answers.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict

import pyotp
from fastapi.testclient import TestClient

from tests.cli_session_harness import CONSOLE, code

UPDATE_ENV = "BRUTOR_UPDATE_SESSION_ANSWERS"
LOGIN_2FA = "/v1/admin/users/login/2fa"
ENROLL = "/v1/admin/users/login/2fa/enroll"

#: Members whose value differs from run to run, and what is recorded instead.
_VARIES = {
    "csrf_token": "csrf-token",
    "session_expires_at": "2099-01-01T00:00:00+00:00",
    "expires_at": "2099-01-01T00:00:00+00:00",
    "last_login": "2026-12-01T00:00:00+00:00",
    "created_at": "2026-12-01T00:00:00+00:00",
    "recovery_codes": ["recovery-code"],
}


def settled(answer: Any) -> Any:
    """`answer` with the values that differ from run to run replaced."""
    if isinstance(answer, list):
        return [settled(item) for item in answer]
    if not isinstance(answer, dict):
        return answer
    out = {key: _VARIES[key] if key in _VARIES and value is not None else settled(value) for key, value in answer.items()}
    if "username" in out and "id" in out:
        out["id"] = f"id-of-{out['username']}"
    if "permissions" in out:
        out["permissions"] = sorted(out["permissions"])
    return out


def _browser(h) -> TestClient:
    return TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})


def _answered(response) -> Dict[str, Any]:
    assert response.status_code == 200, response.text
    return response.json()


def of_a_browser(h, login: str, credentials: dict, clock, enable_second_factor: Callable[[], str]) -> Dict[str, Any]:
    """The answers one administrator's browser gets: the password sign-in,
    the reload after it (`session`, `me`), and the sign-in with a code."""
    browser = _browser(h)
    record = {"sign_in": _answered(browser.post(login, json=credentials))}
    record["session"] = _answered(browser.get("/v1/admin/session"))
    record["me"] = _answered(browser.get("/v1/admin/users/me"))
    secret = enable_second_factor()
    browser = _browser(h)
    record["challenge"] = _answered(browser.post(login, json=credentials))
    record["second_factor"] = _answered(browser.post(LOGIN_2FA, json={"code": code(secret, clock)}))
    return settled(record)


def of_an_enrolment(h, login: str, credentials: dict, clock) -> Dict[str, Any]:
    """The answer of a sign-in that enrols the second factor the tenant asks for."""
    browser = _browser(h)
    assert _answered(browser.post(login, json=credentials))["requires_2fa_enrollment"] is True
    secret = _answered(browser.post(f"{ENROLL}/setup", json={}))["secret"]
    return settled(_answered(browser.post(f"{ENROLL}/verify", json={"code": pyotp.TOTP(secret).at(clock.now)})))


def assert_recorded(path: Path, record: Dict[str, Any]) -> None:
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    if os.environ.get(UPDATE_ENV):
        path.write_text(text, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == text, f"{path.name}: write it again with {UPDATE_ENV}=1"


def assert_every_session_says_who_operates(record: Dict[str, Any], operator: bool) -> None:
    for answer in ("sign_in", "second_factor", "enrolment"):
        if answer in record:
            assert record[answer]["admin"]["is_installation_operator"] is operator, answer
    assert record["me"]["is_installation_operator"] is operator
    assert record["session"]["is_installation_operator"] is operator
    # No session yet, so nothing is said of one.
    assert "is_installation_operator" not in record["challenge"]["admin"]
