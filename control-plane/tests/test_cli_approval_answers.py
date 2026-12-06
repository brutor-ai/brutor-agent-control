# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane's own answers to `brutor approvals`, recorded for the CLI's
tests, so its mock server cannot drift from this one.

Each exchange `brutor approvals list|show|watch|approve|reject` makes is
driven here through the real routes, with the query or body the CLI sends
and a CLI session of a person with a second factor, and recorded in
`cli/crates/brutor-cli/tests/fixtures/control_plane_approval_answers.json`:
method, path, query, request body, step-up header (as `{{code}}`), status
and answer. The CLI's tests (`tests/approvals.rs`) serve these answers and
require the CLI to send these requests.

What is recorded: the pending list (a whole page, and a page of one with
its offset), one approval, one that does not exist; an approve that owes a
step-up, then made with a fresh code; that code presented again for another
decision (refused: a code is accepted once); a reject with its reason; a
decision already made; the person who raised the request approving it; a
request past its deadline; and a service account's token on a decision.

Values that differ per run (moments) are recorded as `{{name}}`
placeholders; everything else is the server's, byte for byte. The approval
token an approve answers with is the requester's, never the approver's: it
is recorded as `{{approval_token}}` and the CLI never shows it.

To re-record on purpose, review the diff and commit it with the change:
    BRUTOR_UPDATE_CLI_ANSWERS=1 pytest tests/test_cli_approval_answers.py
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from app.api.v1.endpoints.admin import tool_approvals as approvals_endpoint
from app.constants import approval_decision as decisions
from app.constants import approvals as approval_status
from app.core.logging_system import BrutorLogger
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services.evidence import core_client
from tests.cli_session_harness import CLI_CLIENT, Clock, bearer, build, cli_headers_2fa, code, enable_totp

UPDATE_ENV = "BRUTOR_UPDATE_CLI_ANSWERS"
RECORDING = (
    Path(__file__).resolve().parents[2] / "cli" / "crates" / "brutor-cli" / "tests" / "fixtures"
    / "control_plane_approval_answers.json"
)
APPROVALS = "/v1/admin/approvals"
RESOLVED_AT = "2026-11-26T10:00:00+00:00"
STEP_UP = "X-Brutor-Step-Up"
#: The approval token the core answers an approve with (the requester's).
TOKEN = "core-approval-token-for-the-requester"

#: Members whose values differ per run: recorded as `{{member}}`.
VOLATILE = {"created_at", "expires_at", "resolved_at", "approval_token"}

#: The query of `brutor approvals list` (the generated client's query type
#: leaves out a member that is None): pending, the operation's largest page.
LIST_QUERY = {"limit": "200", "offset": "0", "status_filter": "pending"}

#: Who raised a3 (the core refuses that person's approve).
RAISED_BY_THE_APPROVER = "a3"
#: Past its deadline when it is decided.
LAPSED = "a4"


def _placeholders(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("{{%s}}" % k if k in VOLATILE and v is not None else _placeholders(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_placeholders(v) for v in value]
    return value


class Recorder:
    def __init__(self, h) -> None:
        self.h = h
        self.exchanges: List[dict] = []

    def call(self, name: str, method: str, path: str, *, query: Optional[Dict[str, str]] = None,
             body: Any = None, headers: Dict[str, str], step_up: Optional[str] = None):
        hdrs = {"X-Brutor-Client": CLI_CLIENT, **headers}
        if step_up is not None:
            hdrs[STEP_UP] = f"totp={step_up}"
        r = self.h.client.request(method, path, params=query, json=body, headers=hdrs)
        self.exchanges.append({
            "name": name,
            "method": method,
            "path": path,
            "query": query,
            "request": body,
            "step_up": None if step_up is None else "totp={{code}}",
            "status": r.status_code,
            "response": _placeholders(r.json()),
        })
        return r


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch, [approvals_endpoint.create_tool_approvals_admin_router(BrutorLogger("cli-approvals"))])

    def seed(s):
        now = datetime.now(timezone.utc)
        rows = [
            ("a1", "send_payment", "agent-1", {"amount": 1200, "currency": "EUR"}, 40),
            ("a2", "delete_branch", "agent-2", {"branch": "release/0.12"}, 30),
            ("a3", "rotate_key", "admin_t1", {"key": "ci"}, 20),
            ("a4", "close_ticket", "agent-4", {"ticket": 4711}, 10),
        ]
        for rid, capability, requester, arguments, age in rows:
            s.add(ToolApprovalRequest(
                originating_delegation_depth=0,
                id=approval_id(rid), tenant_id="t1", server_config_id=None,
                server_name="apps", capability_type="tool", capability_name=capability,
                requester_type="agent", requester_group_id="g1", requester_display=requester,
                call_arguments=arguments,
                status=approval_status.PENDING, token_used="N", timeout_seconds=3600,
                expires_at=now + timedelta(hours=1), created_at=now - timedelta(minutes=age),
            ))
        # Decided earlier: not in the pending list.
        s.add(ToolApprovalRequest(
            originating_delegation_depth=0,
            id=approval_id("a0"), tenant_id="t1", server_config_id=None,
            server_name="apps", capability_type="tool", capability_name="old_call",
            requester_type="agent", requester_group_id="g1", requester_display="agent-0",
            status=approval_status.REJECTED, token_used="N", timeout_seconds=3600,
            expires_at=now - timedelta(hours=1), created_at=now - timedelta(hours=2),
        ))

    harness.seed(seed)
    yield harness
    harness.close()


def approval_id(rid: str) -> str:
    return f"01jcliapproval0000000000{rid}"


@pytest.fixture()
def core(monkeypatch):
    """The gateway core's decision: once per request, the raiser refused, a
    lapsed request expired."""
    decided: Dict[str, str] = {}

    def fake(tenant_id, approval_request_id, decision, **kw):
        if approval_request_id == approval_id(RAISED_BY_THE_APPROVER) and decision == decisions.APPROVE:
            return {"outcome": decisions.SELF_APPROVAL_REFUSED}
        if approval_request_id == approval_id(LAPSED):
            return {"outcome": decisions.EXPIRED}
        if approval_request_id in decided:
            return {"outcome": decisions.ALREADY_RESOLVED, "status": decided[approval_request_id]}
        outcome = decisions.DECISION_OUTCOME[decision]
        decided[approval_request_id] = outcome
        extra = {"approval_token": TOKEN, "approver_is_agent_owner": False} if outcome == "approved" else {}
        return {"outcome": outcome, "status": outcome, "resolved_by": "admin_t1", "resolved_at": RESOLVED_AT,
                **extra}

    monkeypatch.setattr(core_client, "decide_approval", fake)


def _service_account_token(h) -> str:
    sa = "/v1/admin/service-accounts"
    account = h.client.post(sa, headers=h.headers("t1"),
                            json={"name": "ci-watcher", "permissions": ["tool_approval:read"]}).json()
    return h.client.post(f"{sa}/{account['id']}/tokens", headers=h.headers("t1"), json={"name": "t"}).json()["token"]


def _record(h, monkeypatch) -> List[dict]:
    rec = Recorder(h)
    # Issued before the second factor is enrolled (the harness signs in with a password).
    sa = bearer(_service_account_token(h))
    clock = Clock(monkeypatch)
    secret = enable_totp(h)
    cli = cli_headers_2fa(h, secret, clock)
    a1, a2, a3, a4 = (approval_id(r) for r in ("a1", "a2", "a3", "a4"))

    rec.call("list_pending", "GET", APPROVALS, query=LIST_QUERY, headers=cli)
    rec.call("list_pending_page", "GET", APPROVALS, query={"limit": "1", "offset": "1", "status_filter": "pending"},
             headers=cli)
    rec.call("show", "GET", f"{APPROVALS}/{a1}", headers=cli)
    rec.call("show_missing", "GET", f"{APPROVALS}/{approval_id('zz')}", headers=cli)

    note = {"note": "checked with the payee"}
    rec.call("approve_step_up_required", "POST", f"{APPROVALS}/{a1}/approve", body=note, headers=cli)
    fresh = code(secret, clock)
    rec.call("approve_with_step_up", "POST", f"{APPROVALS}/{a1}/approve", body=note, headers=cli, step_up=fresh)
    # The same code for another decision: it was spent.
    reason = {"note": "the branch is protected"}
    rec.call("reject_replayed_code", "POST", f"{APPROVALS}/{a2}/reject", body=reason, headers=cli, step_up=fresh)
    clock.next_step()
    rec.call("reject_with_step_up", "POST", f"{APPROVALS}/{a2}/reject", body=reason, headers=cli,
             step_up=code(secret, clock))
    clock.next_step()
    rec.call("approve_already_decided", "POST", f"{APPROVALS}/{a1}/approve", body={}, headers=cli,
             step_up=code(secret, clock))
    clock.next_step()
    rec.call("approve_self_approval", "POST", f"{APPROVALS}/{a3}/approve", body={}, headers=cli,
             step_up=code(secret, clock))
    clock.next_step()
    rec.call("approve_expired", "POST", f"{APPROVALS}/{a4}/approve", body={}, headers=cli,
             step_up=code(secret, clock))

    rec.call("list_service_account", "GET", APPROVALS, query=LIST_QUERY, headers=sa)
    rec.call("approve_service_account", "POST", f"{APPROVALS}/{a3}/approve", body={}, headers=sa)
    return rec.exchanges


def _text(exchanges: List[dict]) -> str:
    return json.dumps({"recorded_by": "control-plane/tests/test_cli_approval_answers.py", "exchanges": exchanges},
                      indent=2, ensure_ascii=False) + "\n"


EXPECTED = {
    "list_pending": 200, "list_pending_page": 200, "show": 200, "show_missing": 404,
    "approve_step_up_required": 428, "approve_with_step_up": 200, "reject_replayed_code": 401,
    "reject_with_step_up": 200, "approve_already_decided": 409, "approve_self_approval": 403,
    "approve_expired": 410, "list_service_account": 200, "approve_service_account": 403,
}


def test_the_cli_fixtures_are_the_servers_own_answers(h, monkeypatch, core):
    exchanges = _record(h, monkeypatch)
    assert {e["name"]: e["status"] for e in exchanges} == EXPECTED
    text = _text(exchanges)
    if os.environ.get(UPDATE_ENV) == "1":
        RECORDING.write_text(text, encoding="utf-8")
    assert RECORDING.exists(), f"no recording: {UPDATE_ENV}=1 pytest {Path(__file__).name}"
    assert RECORDING.read_text(encoding="utf-8") == text, (
        f"the server's answers to `brutor approvals` changed: {UPDATE_ENV}=1 pytest {Path(__file__).name}, "
        "then run the CLI's tests (cli/crates/brutor-cli/tests/approvals.rs) against the new recording"
    )


def test_what_the_recording_shows(h, monkeypatch, core):
    by_name = {e["name"]: e for e in _record(h, monkeypatch)}
    pending = by_name["list_pending"]["response"]
    # Newest first; the decided request is not pending.
    assert [i["capability_name"] for i in pending["items"]] == [
        "close_ticket", "rotate_key", "delete_branch", "send_payment"]
    assert pending["total"] == 4
    assert by_name["list_pending_page"]["response"]["offset"] == 1
    assert by_name["show"]["response"]["approval"]["call_arguments"] == {"amount": 1200, "currency": "EUR"}
    codes = {name: (e["response"].get("detail") or {}) for name, e in by_name.items() if e["status"] >= 400}
    assert codes["approve_step_up_required"]["code"] == "step_up_required"
    assert codes["reject_replayed_code"]["code"] == "step_up_failed"
    assert codes["approve_self_approval"]["code"] == "self_approval_refused"
    # A service account reads, never decides: it cannot even hold the permission.
    assert by_name["list_service_account"]["response"]["total"] == 4
    assert by_name["approve_service_account"]["status"] == 403


def test_the_recording_never_holds_a_secret(h, monkeypatch, core):
    text = _text(_record(h, monkeypatch))
    assert TOKEN not in text
    assert not re.search(r"bcs_[A-Za-z0-9_-]{8,}|bsa_[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{10,}|totp=\d{6}", text)
