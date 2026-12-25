# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's own answers to the CLI's sign-in, recorded for the CLI's
tests, so its mock server cannot drift from this one.

Each exchange the CLI makes for a sign-in and a decision is driven here
through the real routes with the request body the CLI sends, and recorded in
`cli/crates/brutor-cli/tests/fixtures/control_plane_answers.json`: method,
path, the request body, the status and the answer. The CLI's tests
(`tests/auth.rs`) serve these answers to the CLI and require the CLI to send
these requests. Values that differ per run (tokens, codes, identifiers,
moments) are recorded as `{{name}}` placeholders, which the CLI's tests fill
in; everything else is the server's, byte for byte.

The device sign-in (`POST /v1/admin/auth/device`, `/device/token`: pending,
slow down, issued, used again, denied, expired), the password sign-in asking
for a CLI session (plain, read-only, a second factor owed and its code step,
an enrolment owed), `GET /v1/admin/session` of a CLI session, and a decision
made with a CLI session (`428 step_up_required`, `401 step_up_failed`, and the
decision with its code).

To re-record on purpose, review the diff and commit it with the change:
    BRUTOR_UPDATE_CLI_ANSWERS=1 pytest tests/test_cli_server_answers.py
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

from app.api.v1.endpoints.admin import tool_approvals as approvals_endpoint
from app.constants import approval_decision as decisions
from app.constants import approvals as approval_status
from app.core.logging_system import BrutorLogger
from app.database.models.admin_device_authorization import AdminDeviceAuthorization
from app.database.models.tenant import Tenant
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services.evidence import core_client
from tests.admin_endpoint_harness import PASSWORD
from tests.cli_session_harness import CLI_CLIENT, DEVICE, LOGIN, Clock, bearer, build, code, console_sign_in, enable_totp
from tests.principal_matrix import community_principals

UPDATE_ENV = "BRUTOR_UPDATE_CLI_ANSWERS"
RECORDING = (
    Path(__file__).resolve().parents[2] / "cli" / "crates" / "brutor-cli" / "tests" / "fixtures"
    / "control_plane_answers.json"
)
LOGIN_2FA = "/v1/admin/users/login/2fa"
SESSION = "/v1/admin/session"
HOST_LABEL = "{{host_label}}"
RESOLVED_AT = "2026-11-26T10:00:00+00:00"

#: Members whose values differ per run: recorded as `{{member}}`.
VOLATILE = {
    "access_token", "temp_token", "device_code", "user_code", "session_id", "id",
    "session_expires_at", "expires_at", "idle_expires_at", "last_login", "created_at", "expires_in",
    "csrf_token", "resolved_at", "decided_at",
    # What the person holds differs by edition (the Enterprise permissions).
    "permissions",
}

#: The request bodies the CLI sends (`cli/crates/brutor-cli/src/commands/auth.rs`).
#: (the generated client's request types leave out a member that is None).
NARROWING = {"client_kind": "cli", "host_label": HOST_LABEL, "read_only": False}
#: (a Community CLI sends no tenant: the server finds it from the user name).
PASSWORD_BODY = {**NARROWING, "password": "{{password}}", "username": "admin_t1"}
POLL_BODY = {"device_code": "{{device_code}}", "grant_type": "urn:ietf:params:oauth:grant-type:device_code"}
TWO_FACTOR_BODY = {"code": "{{code}}", "temp_token": "{{temp_token}}"}


def _placeholders(value: Any, key: str = "") -> Any:
    """`value` with every volatile member a placeholder; a user code inside
    a URL too."""
    if isinstance(value, dict):
        return {k: ("{{%s}}" % k if k in VOLATILE and v is not None else _placeholders(v, k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_placeholders(v, key) for v in value]
    if isinstance(value, str):
        return re.sub(r"user_code=[A-Z]{4}-[A-Z]{4}", "user_code={{user_code}}", value)
    return value


def _fill(body: Any, values: Dict[str, str]) -> Any:
    """A recorded request with its placeholders filled in."""
    if isinstance(body, dict):
        return {k: _fill(v, values) for k, v in body.items()}
    if isinstance(body, str) and body.startswith("{{") and body.endswith("}}"):
        return values[body[2:-2]]
    return body


class Recorder:
    def __init__(self, h) -> None:
        self.h = h
        self.exchanges: List[dict] = []

    def call(self, name: str, method: str, path: str, request: Any = None, *, values=None, headers=None):
        """Make the exchange `name` (the request filled from `values`) and record it."""
        hdrs = {"X-Brutor-Client": CLI_CLIENT, **(headers or {})}
        sent = _fill(request, values or {}) if request is not None else None
        r = self.h.client.request(method, path, json=sent, headers=hdrs)
        self.exchanges.append({
            "name": name,
            "method": method,
            "path": path,
            "request": request,
            "status": r.status_code,
            "response": _placeholders(r.json()),
        })
        return r


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch, [approvals_endpoint.create_tool_approvals_admin_router(BrutorLogger("cli-answers"))])

    def seed(s):
        now = datetime.now(timezone.utc)
        s.add(ToolApprovalRequest(
            originating_delegation_depth=0,
            id="a-1", tenant_id="t1", server_config_id=None, server_name="apps",
            capability_type="tool", capability_name="send_payment",
            requester_type="agent", requester_group_id="g1", requester_display="agent-1",
            status=approval_status.PENDING, token_used="N", timeout_seconds=60,
            expires_at=now + timedelta(hours=1), created_at=now - timedelta(minutes=10),
        ))

    harness.seed(seed)
    yield harness
    harness.close()


def _forget_polls(h) -> None:
    s = h.Factory()
    try:
        for row in s.query(AdminDeviceAuthorization).all():
            row.last_polled_at = None
        s.commit()
    finally:
        s.close()


def _expire_all(h) -> None:
    s = h.Factory()
    try:
        for row in s.query(AdminDeviceAuthorization).all():
            row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        s.commit()
    finally:
        s.close()


def _record(h, monkeypatch) -> List[dict]:
    rec = Recorder(h)
    host = {"host_label": "build-host", "password": PASSWORD}

    # The device sign-in, approved in the Console.
    start = rec.call("device_start", "POST", DEVICE, NARROWING, values=host).json()
    dc = {"device_code": start["device_code"]}
    rec.call("device_token_pending", "POST", f"{DEVICE}/token", POLL_BODY, values=dc)
    rec.call("device_token_slow_down", "POST", f"{DEVICE}/token", POLL_BODY, values=dc)
    browser, csrf = console_sign_in(h)
    assert browser.post(f"{DEVICE}/{start['user_code']}/approve", headers=csrf).status_code == 200
    _forget_polls(h)
    issued = rec.call("device_token_issued", "POST", f"{DEVICE}/token", POLL_BODY, values=dc).json()
    rec.call("device_token_used", "POST", f"{DEVICE}/token", POLL_BODY, values=dc)
    rec.call("session_cli", "GET", SESSION, headers=bearer(issued["access_token"]))

    # Denied, then expired.
    denied = h.client.post(DEVICE, json=_fill(NARROWING, host)).json()
    assert browser.post(f"{DEVICE}/{denied['user_code']}/deny", headers=csrf).status_code == 200
    rec.call("device_token_denied", "POST", f"{DEVICE}/token", POLL_BODY, values={"device_code": denied["device_code"]})
    late = h.client.post(DEVICE, json=_fill(NARROWING, host)).json()
    _expire_all(h)
    rec.call("device_token_expired", "POST", f"{DEVICE}/token", POLL_BODY, values={"device_code": late["device_code"]})

    # The password sign-in asking for a CLI session.
    rec.call("password_cli", "POST", LOGIN, PASSWORD_BODY, values=host)
    # Narrowed to two read permissions, the same in either edition.
    rec.call("password_cli_read_only", "POST", LOGIN,
             {**PASSWORD_BODY, "read_only": True, "scope": ["admin:audit:read", "agent_identity:read"]}, values=host)

    # An enrolment owed (the tenant requires a second factor; this person has none).
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "required_all"}))
    rec.call("password_cli_enrollment_required", "POST", LOGIN, PASSWORD_BODY, values=host)
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "optional"}))

    # A second factor owed, its code step, and a decision made with that session.
    clock = Clock(monkeypatch)
    secret = enable_totp(h)
    challenge = rec.call("password_cli_2fa_challenge", "POST", LOGIN, PASSWORD_BODY, values=host).json()
    done = rec.call(
        "login_2fa_cli", "POST", LOGIN_2FA, TWO_FACTOR_BODY,
        values={"temp_token": challenge["temp_token"], "code": code(secret, clock)},
    ).json()
    clock.next_step()
    cli = bearer(done["access_token"])
    approve = "/v1/admin/approvals/a-1/approve"
    decision = {"note": "checked"}
    rec.call("decision_step_up_required", "POST", approve, decision, headers=cli)
    wrong = f"{int(code(secret, clock)) ^ 1:06d}"
    rec.call("decision_step_up_failed", "POST", approve, decision,
             headers={**cli, "X-Brutor-Step-Up": f"totp={wrong}"})
    clock.next_step()
    rec.call("decision_with_step_up", "POST", approve, decision,
             headers={**cli, "X-Brutor-Step-Up": f"totp={code(secret, clock)}"})

    return rec.exchanges


@pytest.fixture()
def core(monkeypatch):
    def fake(tenant_id, approval_request_id, decision, **kw):
        outcome = decisions.DECISION_OUTCOME[decision]
        extra = {"approval_token": "tok", "approver_is_agent_owner": False} if outcome == "approved" else {}
        return {"outcome": outcome, "status": outcome, "resolved_by": "admin:x", "resolved_at": RESOLVED_AT, **extra}

    monkeypatch.setattr(core_client, "decide_approval", fake)


def _text(exchanges: List[dict]) -> str:
    return json.dumps({"recorded_by": "control-plane/tests/test_cli_server_answers.py", "exchanges": exchanges},
                      indent=2, ensure_ascii=False) + "\n"


def test_the_cli_fixtures_are_the_servers_own_answers(h, monkeypatch, core):
    # Who operates the installation differs by edition: the Community answer is recorded.
    with community_principals():
        exchanges = _record(h, monkeypatch)
    statuses = {e["name"]: e["status"] for e in exchanges}
    assert statuses == {
        "device_start": 200, "device_token_pending": 400, "device_token_slow_down": 400,
        "device_token_issued": 200, "device_token_used": 400, "session_cli": 200,
        "device_token_denied": 400, "device_token_expired": 400,
        "password_cli": 200, "password_cli_read_only": 200, "password_cli_2fa_challenge": 200,
        "login_2fa_cli": 200, "decision_step_up_required": 428, "decision_step_up_failed": 401,
        "decision_with_step_up": 200, "password_cli_enrollment_required": 200,
    }
    text = _text(exchanges)
    if os.environ.get(UPDATE_ENV) == "1":
        RECORDING.write_text(text, encoding="utf-8")
    assert RECORDING.exists(), f"no recording: {UPDATE_ENV}=1 pytest {Path(__file__).name}"
    assert RECORDING.read_text(encoding="utf-8") == text, (
        f"the server's answers to the CLI changed: {UPDATE_ENV}=1 pytest {Path(__file__).name}, "
        "then run the CLI's tests (cli/crates/brutor-cli/tests/auth.rs) against the new recording"
    )


def test_the_recording_never_holds_a_secret(h, monkeypatch, core):
    text = _text(_record(h, monkeypatch))
    assert PASSWORD not in text
    assert not re.search(r"bcs_[A-Za-z0-9_-]{8,}|bdc_[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{10,}", text)
