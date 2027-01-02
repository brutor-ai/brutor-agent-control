# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Step-up on decisions made with a CLI session (`app/core/admin_user/step_up.py`).

The decisions: a tool approval's approve and reject, a contract's approve,
reject and promote. Made with a CLI session by a person with a second
factor, each needs `X-Brutor-Step-Up: totp=<code>`:

* without it, `428 step_up_required` and nothing is decided;
* a wrong code, `401 step_up_failed`, audited and counted toward the
  account's proof of work;
* a code is accepted once, under the sign-in's replay rule: a code used at
  sign-in, or at another decision, is refused;
* the guesses share the sign-in code step's limit.

A Console session is unchanged (no code asked, none spent); a header never
turns a session into another kind; a CLI token is never a cookie. What was
checked is recorded on the audit row and, for a tool approval, sent to the
core for its decision row. Automation never decides. The rule of who may
approve a tool approval (not the person who raised it) is the core's, and
holds for CLI sessions as for any other.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin import tool_approvals as approvals_endpoint
from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.constants import approval_decision as decisions
from app.constants import approvals as approval_status
from app.core.admin_user.browser_session import SESSION_COOKIE
from app.core.logging_system import BrutorLogger
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services.evidence import core_client
from tests.admin_endpoint_harness import PASSWORD
from tests.cli_session_harness import (
    CONSOLE,
    LOGIN,
    Clock,
    audit_rows,
    bearer,
    build,
    cli_headers,
    cli_headers_2fa,
    cli_sign_in,
    code,
    code_of,
    console_sign_in,
    enable_totp,
    step_up,
)

RESOLVED_AT = "2026-11-26T12:00:00+00:00"


@pytest.fixture()
def h(monkeypatch):
    harness = build(monkeypatch, [
        approvals_endpoint.create_tool_approvals_admin_router(BrutorLogger("step-up")),
        create_ai_system_contracts_router(BrutorLogger("step-up")),
    ])

    def seed(s):
        now = datetime.now(timezone.utc)
        for rid in ("a-1", "a-2", "a-3"):
            s.add(ToolApprovalRequest(
                originating_delegation_depth=0,
                id=rid, tenant_id="t1", server_config_id=None, server_name="apps",
                capability_type="tool", capability_name="send_payment",
                requester_type="agent", requester_group_id="g1", requester_display="agent-1",
                status=approval_status.PENDING, token_used="N", timeout_seconds=60,
                expires_at=now + timedelta(hours=1), created_at=now - timedelta(minutes=10),
            ))
        s.add(ResourceGroup(id="sys", tenant_id="t1", name="sys", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
                            owner="team", intended_use="x"))
    harness.seed(seed)
    yield harness
    harness.close()


@pytest.fixture()
def core(monkeypatch):
    calls = []
    answer = {"value": None}

    def fake(tenant_id, approval_request_id, decision, **kw):
        calls.append({"id": approval_request_id, "decision": decision, **kw})
        if answer["value"] is not None:
            return answer["value"]
        outcome = decisions.DECISION_OUTCOME[decision]
        extra = {"approval_token": "tok"} if outcome == "approved" else {}
        if outcome == "approved":
            extra["approver_is_agent_owner"] = False
        return {"outcome": outcome, "status": outcome, "resolved_by": "admin:x", "resolved_at": RESOLVED_AT, **extra}

    monkeypatch.setattr(core_client, "decide_approval", fake)
    return calls, answer


@pytest.fixture()
def clock(monkeypatch):
    return Clock(monkeypatch)


def _decide(h, rid, verb, headers):
    return h.client.post(f"/v1/admin/approvals/{rid}/{verb}", json={"note": "checked"}, headers=headers)


def _mint(h, headers=None):
    r = h.client.post("/v1/admin/ai-systems/sys/contracts", params={"force": "true"},
                      headers=headers or h.headers("t1"))
    assert r.status_code == 200, r.text
    return r.json()["contract"]["id"]


def _other_person(h):
    """A second person holding every permission, to decide what admin_t1 minted."""
    from tests.cli_session_harness import add_admin
    from tests.app_factory import every_permission

    add_admin(h, "t1", "approver", [p.value for p in every_permission() if p.value != "system:admin"])
    return "approver"


class TestACliDecisionNeedsAFreshCode:
    @pytest.mark.parametrize("verb", ["approve", "reject"])
    def test_without_the_header_nothing_is_decided(self, h, core, clock, verb):
        calls, _ = core
        secret = enable_totp(h)
        r = _decide(h, "a-1", verb, cli_headers_2fa(h, secret, clock))
        assert r.status_code == 428 and code_of(r) == "step_up_required"
        detail = r.json()["detail"]
        assert detail["header"] == "X-Brutor-Step-Up" and detail["methods"] == ["totp"]
        assert calls == []

    @pytest.mark.parametrize("header", ["totp=12345", "totp=1234567", "hotp=123456", "123456", "totp=12a456", ""])
    def test_a_malformed_header_is_no_code(self, h, core, clock, header):
        calls, _ = core
        secret = enable_totp(h)
        r = _decide(h, "a-1", "approve", {**cli_headers_2fa(h, secret, clock), "X-Brutor-Step-Up": header})
        assert r.status_code == 428 and calls == []

    @pytest.mark.parametrize("verb", ["approve", "reject"])
    def test_a_fresh_code_decides_and_is_recorded(self, h, core, clock, verb):
        calls, _ = core
        secret = enable_totp(h)
        r = _decide(h, "a-1", verb, {**cli_headers_2fa(h, secret, clock), **step_up(secret, clock)})
        assert r.status_code == 200, r.text
        (call,) = calls
        assert call["assurance"] == {"session_kind": "cli", "channel": "cli", "step_up": "totp"}
        (row,) = audit_rows(h, f"tool_approval.{verb}")
        assert row.channel == "cli"
        assert (row.details["step_up"], row.details["session_kind"]) == ("totp", "cli")

    def test_a_wrong_code_is_refused_audited_and_counted(self, h, core, clock):
        calls, _ = core
        secret = enable_totp(h)
        good = code(secret, clock)
        wrong = f"{(int(good) + 1) % 1_000_000:06d}"
        headers = cli_headers_2fa(h, secret, clock)
        good = code(secret, clock)
        wrong = f"{(int(good) + 1) % 1_000_000:06d}"
        r = _decide(h, "a-1", "approve", {**headers, "X-Brutor-Step-Up": f"totp={wrong}"})
        assert r.status_code == 401 and code_of(r) == "step_up_failed"
        assert calls == []
        (failed,) = audit_rows(h, "tool_approval.approve.step_up_failed")
        assert failed.success is False and failed.channel == "cli"
        assert failed.details["failed_attempts"] == 1
        assert wrong not in str(failed.details) and good not in str(failed.details)

    def test_a_wrong_step_up_code_does_not_end_the_session(self, h, core, clock):
        secret = enable_totp(h)
        headers = cli_headers_2fa(h, secret, clock)
        _decide(h, "a-1", "approve", {**headers, "X-Brutor-Step-Up": "totp=000000"})
        assert h.client.get("/v1/admin/session", headers=headers).status_code == 200


class TestWhoHasAPasskeyAndNoApp:
    """A terminal has no passkey and this person has no code: the decision is
    made in the console. Never "has no code, so needs none"."""

    def test_the_decision_is_sent_to_the_console(self, h, core, clock):
        from app.database.models.admin import TenantAdmin
        from app.database.models.admin_passkey import AdminPasskey

        calls, _ = core
        headers = cli_headers(h)

        def passkey(s):
            admin = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one()
            s.add(AdminPasskey(id="p", principal="tenant", admin_id=admin.id, tenant_id="t1", rp_id="admin.example", credential_id=b"c",
                               public_key=b"k", sign_count=0, backup_eligible=False, backed_up=False, transports=[], name="Mac"))
        h.seed(passkey)
        for more in ({}, {"X-Brutor-Step-Up": "totp=123456"}):
            r = _decide(h, "a-1", "approve", {**headers, **more})
            assert r.status_code == 403 and code_of(r) == "step_up_in_console"
        assert calls == []

    def test_so_it_is_where_administrators_use_passkeys_only(self, h, core, clock):
        from app.database.models.tenant import Tenant

        calls, _ = core
        secret = enable_totp(h)
        headers = {**cli_headers_2fa(h, secret, clock), **step_up(secret, clock)}
        h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update(
            {"passkeys_only_app_until": datetime.now(timezone.utc) + timedelta(days=1)}))
        r = _decide(h, "a-1", "approve", headers)
        assert r.status_code == 403 and code_of(r) == "step_up_in_console" and calls == []


class TestACodeIsAcceptedOnce:
    def test_the_same_code_never_decides_twice(self, h, core, clock):
        calls, _ = core
        secret = enable_totp(h)
        headers = {**cli_headers_2fa(h, secret, clock), **step_up(secret, clock)}
        assert _decide(h, "a-1", "approve", headers).status_code == 200
        r = _decide(h, "a-2", "approve", headers)
        assert r.status_code == 401 and code_of(r) == "step_up_failed"
        assert [c["id"] for c in calls] == ["a-1"]
        clock.next_step()
        assert _decide(h, "a-2", "approve", {**headers, **step_up(secret, clock)}).status_code == 200

    def test_the_code_of_the_sign_in_is_not_a_step_up(self, h, core, clock):
        calls, _ = core
        secret = enable_totp(h)
        r = h.client.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1",
                                       "client_kind": "cli"})
        signed_in_with = code(secret, clock)
        done = h.client.post("/v1/admin/users/login/2fa",
                             json={"temp_token": r.json()["temp_token"], "code": signed_in_with})
        token = done.json()["access_token"]
        r = _decide(h, "a-1", "approve", {**bearer(token), "X-Brutor-Step-Up": f"totp={signed_in_with}"})
        assert r.status_code == 401 and calls == []

    def test_a_code_from_an_earlier_step_is_refused(self, h, core, clock):
        secret = enable_totp(h)
        headers = cli_headers_2fa(h, secret, clock)
        assert _decide(h, "a-1", "approve", {**headers, **step_up(secret, clock)}).status_code == 200
        earlier = code(secret, type("C", (), {"now": clock.now - 30})())
        r = _decide(h, "a-2", "approve", {**headers, "X-Brutor-Step-Up": f"totp={earlier}"})
        assert r.status_code == 401

    def test_a_refused_decision_spends_its_code(self, h, core, clock):
        """The code's step is taken before the decision: a decision the core
        refuses does not hand the code back for another."""
        calls, answer = core
        secret = enable_totp(h)
        answer["value"] = {"outcome": decisions.ALREADY_RESOLVED, "status": "approved"}
        headers = {**cli_headers_2fa(h, secret, clock), **step_up(secret, clock)}
        assert _decide(h, "a-1", "approve", headers).status_code == 409
        answer["value"] = None
        assert _decide(h, "a-2", "approve", headers).status_code == 401

    def test_guesses_share_the_sign_in_code_steps_limit(self, monkeypatch):
        h = build(monkeypatch, [approvals_endpoint.create_tool_approvals_admin_router(BrutorLogger("s"))],
                  limited=True)
        try:
            clock = Clock(monkeypatch)
            secret = enable_totp(h)
            headers = cli_headers_2fa(h, secret, clock)
            answers = [_decide(h, "a-1", "approve", {**headers, "X-Brutor-Step-Up": f"totp={n:06d}"}).status_code
                       for n in range(7)]
            # One budget with the sign-in's code step, which spent one of five.
            assert answers[:4] == [401] * 4 and answers[4:] == [429, 429, 429]
        finally:
            h.close()


class TestOnlyACliSessionIsAsked:
    def test_a_console_session_decides_without_a_code_and_spends_none(self, h, core, clock):
        calls, _ = core
        secret = enable_totp(h)
        browser, csrf = console_sign_in_2fa(h, secret, clock)
        clock.next_step()
        cli = cli_headers_2fa(h, secret, clock)
        sent = code(secret, clock)
        r = browser.post("/v1/admin/approvals/a-1/approve", json={}, headers={**csrf, "X-Brutor-Step-Up": f"totp={sent}"})
        assert r.status_code == 200, r.text
        assert calls[0]["assurance"] == {"session_kind": "console", "channel": "console", "step_up": "not_required"}
        # The header was not read: the code is still good for a CLI decision.
        assert _decide(h, "a-2", "approve", {**cli, "X-Brutor-Step-Up": f"totp={sent}"}).status_code == 200

    def test_a_scripts_bearer_session_is_not_a_cli_session(self, h, core, clock):
        calls, _ = core
        enable_totp(h)
        # No second factor at sign-in for this script: a person without TOTP.
        from tests.cli_session_harness import add_admin

        add_admin(h, "t1", "scripter", ["tool_approval:manage", "tool_approval:read"])
        r = h.client.post(LOGIN, json={"username": "scripter", "password": PASSWORD, "tenant_id": "t1"})
        assert _decide(h, "a-1", "approve", bearer(r.json()["access_token"])).status_code == 200
        assert calls[0]["assurance"]["session_kind"] == "console"

    @pytest.mark.parametrize("forged", [{"X-Brutor-Session-Kind": "console"}, {"X-Brutor-Channel": "console"},
                                        {"Origin": CONSOLE}])
    def test_a_header_does_not_make_a_cli_session_another_kind(self, h, core, clock, forged):
        calls, _ = core
        secret = enable_totp(h)
        r = _decide(h, "a-1", "approve", {**cli_headers_2fa(h, secret, clock), **forged})
        assert r.status_code in (403, 428) and calls == []

    def test_a_cli_token_presented_as_the_consoles_cookie_is_refused(self, h, core, clock):
        calls, _ = core
        token = cli_sign_in(h)["access_token"]
        enable_totp(h)
        browser = h.client.__class__(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
        r = browser.post("/v1/admin/approvals/a-1/approve", json={},
                         headers={"Cookie": f"{SESSION_COOKIE}={token}", "X-CSRF-Token": "x"})
        assert r.status_code == 401 and calls == []

    def test_without_a_second_factor_the_decision_says_so(self, h, core, clock):
        calls, _ = core
        assert _decide(h, "a-1", "approve", cli_headers(h)).status_code == 200
        assert calls[0]["assurance"] == {"session_kind": "cli", "channel": "cli", "step_up": "not_enrolled"}
        (row,) = audit_rows(h, "tool_approval.approve")
        assert row.details["step_up"] == "not_enrolled"


class TestTheSelfApprovalRuleIsTheSameForTheCli:
    @pytest.mark.parametrize("via", ["console", "cli"])
    def test_the_raiser_is_refused_whatever_the_session(self, h, core, clock, via):
        calls, answer = core
        secret = enable_totp(h)
        answer["value"] = {"outcome": decisions.SELF_APPROVAL_REFUSED}
        if via == "cli":
            headers = {**cli_headers_2fa(h, secret, clock), **step_up(secret, clock)}
            r = _decide(h, "a-1", "approve", headers)
        else:
            browser, csrf = console_sign_in_2fa(h, secret, clock)
            r = browser.post("/v1/admin/approvals/a-1/approve", json={}, headers=csrf)
        assert r.status_code == 403 and code_of(r) == "self_approval_refused"
        # The core decided it from the same approver either way.
        assert calls[0]["approver_id"]


class TestAutomationNeverDecides:
    def test_a_service_account_cannot_hold_or_use_a_decision_permission(self, h, core, clock):
        calls, _ = core
        sa = "/v1/admin/service-accounts"
        for permission in ("tool_approval:manage", "ai_system_contract:approve"):
            r = h.client.post(sa, headers=h.headers("t1"), json={"name": f"ci-{permission[:4]}",
                                                                   "permissions": [permission]})
            assert r.status_code in (400, 403, 422), r.text
        account = h.client.post(sa, headers=h.headers("t1"),
                                json={"name": "ci-bot", "permissions": ["tool_approval:read"]}).json()
        token = h.client.post(f"{sa}/{account['id']}/tokens", headers=h.headers("t1"),
                              json={"name": "t"}).json()["token"]
        assert _decide(h, "a-1", "approve", bearer(token)).status_code == 403
        cid = _mint(h)
        assert h.client.post(f"/v1/admin/contracts/{cid}/approve", json={}, headers=bearer(token)).status_code == 403
        assert calls == []

    @pytest.mark.parametrize("principal", ["service_account", "integration", "nobody"])
    def test_the_step_up_refuses_any_principal_that_is_not_a_persons(self, principal):
        """Whatever permissions it claims: the decision routes ask the
        permission first, and this is the second wall."""
        from starlette.requests import Request

        from app.core.admin_user.step_up import require_step_up
        from app.core.refusal import Refusal

        dependency = require_step_up("tool_approval.approve")
        request = Request({"type": "http", "method": "POST", "path": "/", "headers": [], "query_string": b""})
        caller = type("Caller", (), {"id": "x", "has_permission": lambda self, p: True})()
        with pytest.raises(Refusal) as refused:
            dependency(request=request, admin_and_type=(caller, principal), audit=None, db=None)
        assert (refused.value.status_code, refused.value.code) == (403, "decision_needs_a_person")


class TestContractDecisionsNeedTheCodeToo:
    @pytest.mark.parametrize("verb,body", [("approve", {}), ("reject", {"reason": "too broad"})])
    def test_approve_and_reject(self, h, clock, verb, body):
        cid = _mint(h)
        who = _other_person(h)
        secret = enable_totp(h, who)
        headers = cli_headers_2fa(h, secret, clock, who)
        r = h.client.post(f"/v1/admin/contracts/{cid}/{verb}", json=body, headers=headers)
        assert r.status_code == 428 and code_of(r) == "step_up_required"
        r = h.client.post(f"/v1/admin/contracts/{cid}/{verb}", json=body, headers={**headers, **step_up(secret, clock)})
        assert r.status_code == 200, r.text
        (row,) = audit_rows(h, f"ai_system_contract_{verb}")
        assert row.channel == "cli" and row.details["step_up"] == "totp"

    def test_promote(self, h, clock, monkeypatch):
        from app.services import ai_system_contract_service

        monkeypatch.setattr(ai_system_contract_service, "_require_replay_into_production", lambda db, c: None)
        cid = _mint(h)
        who = _other_person(h)
        secret = enable_totp(h, who)
        headers = cli_headers_2fa(h, secret, clock, who)
        assert h.client.post(f"/v1/admin/contracts/{cid}/approve", json={},
                             headers={**headers, **step_up(secret, clock)}).status_code == 200
        r = h.client.post(f"/v1/admin/contracts/{cid}/promote", headers={**headers, **step_up(secret, clock)})
        assert r.status_code == 401  # the approval's code, used again
        clock.next_step()
        r = h.client.post(f"/v1/admin/contracts/{cid}/promote", headers={**headers, **step_up(secret, clock)})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "active"


def console_sign_in_2fa(h, secret, clock):
    """The Admin Console signed in as admin_t1, who has a second factor."""
    from app.core.admin_user.browser_session import CHALLENGE_COOKIE

    browser = h.client.__class__(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})
    r = browser.post(LOGIN, json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"})
    assert r.status_code == 200 and r.json()["requires_2fa"], r.text
    done = browser.post("/v1/admin/users/login/2fa", json={"code": code(secret, clock)})
    assert done.status_code == 200, done.text
    return browser, {"X-CSRF-Token": done.json()["csrf_token"]}
