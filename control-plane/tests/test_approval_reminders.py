# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A pending approval hold reminds its approvers, then escalates.

A hold waits a day by default. Halfway through its window it raises a
reminder for the people who can decide it; at 80 % it escalates, naming the
AI System's owner and the tenant's administrators who may approve. Both are
Assurance Inbox items (`approval_timeout`), so the tenant's channels carry
them, and each is raised once per hold. The shares are configured per group
(earliest wins down the chain; 0 for none), per tenant, else the platform's.

Adversarial cases: a hold decided, expired, or past its deadline raises
nothing; a sweep run again raises nothing twice; a child cannot postpone
its parent's reminder; an escalation set before its reminder is refused.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.constants import approval_window as aw
from app.core.logging_system import BrutorLogger
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tenant import Tenant
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.services import approval_reminders as ar
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
DAY = timedelta(days=1)


class TestTheRule:
    def test_a_day_and_half_and_eighty_percent_by_default(self):
        assert aw.PLATFORM_DEFAULT_SECONDS == 86_400
        assert (aw.PLATFORM_REMINDER_PERCENT, aw.PLATFORM_ESCALATION_PERCENT) == (50, 80)

    @pytest.mark.parametrize("chain, tenant, expect", [
        ([("team", None), ("org", None)], None, (50, "platform", None)),
        ([("team", None), ("org", None)], 30, (30, "tenant", None)),
        ([("team", 70), ("org", 40)], 10, (40, "resource_group", "org")),  # earliest wins: a child cannot postpone
        ([("team", 20), ("org", 40)], None, (20, "resource_group", "team")),
        ([("team", 0), ("org", 40)], None, (40, "resource_group", "org")),  # "none" does not override a parent
        ([("team", 0), ("org", None)], 30, (0, "resource_group", "team")),  # the chain says none
        ([("team", None)], 0, (0, "tenant", None)),
    ])
    def test_the_share_a_hold_gets(self, chain, tenant, expect):
        assert aw.effective_percent(chain, tenant, 50) == expect

    @pytest.mark.parametrize("reminder, escalation, ok", [
        (None, None, True), (50, 80, True), (0, 80, True), (50, 0, True), (80, 50, False), (50, 50, False),
        (100, None, False), (-1, None, False), (True, None, False), (None, 99, True),
    ])
    def test_a_pair_on_one_group(self, reminder, escalation, ok):
        assert (aw.validate_percents(reminder, escalation) is None) is ok

    @pytest.mark.parametrize("elapsed, percent, expect", [
        (timedelta(hours=11, minutes=59), 50, False), (timedelta(hours=12), 50, True),
        (timedelta(hours=23), 0, False), (timedelta(hours=1), 1, True),
    ])
    def test_due(self, elapsed, percent, expect):
        assert ar.due(NOW - elapsed, NOW - elapsed + DAY, percent, NOW) is expect


@pytest.fixture()
def h():
    log = BrutorLogger("test-approval-reminders")
    harness = build_admin_harness(
        [create_resource_groups_router(UsageLimitEnforcer(logger=log), log), create_tenant_settings_router(log)],
        logger_name="test-approval-reminders",
    )

    def fn(s):
        s.add(ResourceGroup(id="org", tenant_id="t1", name="org", hierarchy_level=0, inherit_resources=True,
                            is_active=True, is_system=False, group_type=GroupType.ORGANIZATION))
        s.flush()
        s.add(ResourceGroup(id="sys", tenant_id="t1", name="sys", parent_group_id="org", hierarchy_level=1,
                            inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
                            system_kind="agent", owner="claims-team"))
        s.flush()
        s.add(ResourceGroup(id="team", tenant_id="t1", name="team", parent_group_id="sys", hierarchy_level=2,
                            inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.TEAM))

    harness.seed(fn)
    yield harness
    harness.close()


def _hold(h, hid, *, age, window=DAY, status="pending", group="team"):
    def fn(s):
        s.add(ToolApprovalRequest(
            id=hid, tenant_id="t1", capability_type="tool", capability_name="send_email",
            requester_type="api_key", requester_group_id=group, requester_display="agent-7", status=status,
            token_used="N", originating_delegation_depth=0,
            timeout_seconds=int(window.total_seconds()), created_at=NOW - age,
            expires_at=NOW - age + window,
        ))

    h.seed(fn)


def _sweep(h, now=NOW):
    s = h.Factory()
    try:
        n = ar.sweep(s, now=now)
        s.commit()
        return n
    finally:
        s.close()


def _items(h):
    s = h.Factory()
    try:
        return {i.fingerprint: (i.severity, i.category, i.ai_system_id, i.title, i.evidence)
                for i in s.query(AssuranceInboxItem).all()}
    finally:
        s.close()


def _row(h, hid):
    s = h.Factory()
    try:
        r = s.query(ToolApprovalRequest).filter_by(id=hid).one()
        return r.reminded_at, r.escalated_at
    finally:
        s.close()


class TestTheSweep:
    def test_nothing_before_half_of_the_window(self, h):
        _hold(h, "tar-young", age=timedelta(hours=11))
        assert _sweep(h) == 0 and _items(h) == {}

    def test_a_reminder_at_half_once(self, h):
        _hold(h, "tar-1", age=timedelta(hours=13))
        assert _sweep(h) == 1
        [(fp, (severity, category, system, title, evidence))] = _items(h).items()
        assert fp == ar.reminder_fingerprint("tar-1") and severity == "warning" and category == "approval_timeout"
        assert system == "sys" and "tool send_email" in title and "expires in 11 h" in title
        assert evidence["approval_request_id"] == "tar-1" and evidence["reminder_percent"] == 50
        assert _row(h, "tar-1")[0] is not None and _row(h, "tar-1")[1] is None
        assert _sweep(h) == 0 and len(_items(h)) == 1

    def test_an_escalation_names_the_owner_and_the_approvers(self, h):
        _hold(h, "tar-2", age=timedelta(hours=20))
        assert _sweep(h) == 1
        items = _items(h)
        severity, _c, _s, title, evidence = items[ar.escalation_fingerprint("tar-2")]
        assert severity == "critical" and "escalated to owner claims-team" in title
        assert evidence["escalated_to"]["owner"] == "claims-team"
        assert "admin_t1" in evidence["escalated_to"]["approvers"]
        reminded, escalated = _row(h, "tar-2")
        assert reminded is not None and escalated is not None
        assert _sweep(h, NOW + timedelta(hours=2)) == 0

    def test_a_reminded_hold_escalates_later(self, h):
        _hold(h, "tar-3", age=timedelta(hours=13))
        _sweep(h)
        assert _sweep(h, NOW + timedelta(hours=7)) == 1
        assert set(_items(h)) == {ar.reminder_fingerprint("tar-3"), ar.escalation_fingerprint("tar-3")}

    @pytest.mark.parametrize("status", ["approved", "rejected", "expired", "consumed"])
    def test_a_decided_hold_says_nothing(self, h, status):
        _hold(h, "tar-d", age=timedelta(hours=20), status=status)
        assert _sweep(h) == 0 and _items(h) == {}

    def test_a_hold_past_its_deadline_says_nothing(self, h):
        _hold(h, "tar-late", age=timedelta(hours=25))
        assert _sweep(h) == 0

    def test_a_short_window_is_reminded_on_time(self, h):
        _hold(h, "tar-short", age=timedelta(seconds=31), window=timedelta(seconds=60))
        assert _sweep(h) == 1

    def test_shares_follow_the_group_then_the_tenant(self, h):
        def fn(s):
            s.query(ResourceGroup).filter_by(id="org").one().approval_reminder_percent = 10
            s.query(ResourceGroup).filter_by(id="team").one().approval_escalation_percent = 0
            s.query(Tenant).filter_by(id="t1").one().default_approval_escalation_percent = 30

        h.seed(fn)
        _hold(h, "tar-4", age=timedelta(hours=8))  # 33 %: past the org's 10 %, the escalation is off
        assert _sweep(h) == 1
        assert set(_items(h)) == {ar.reminder_fingerprint("tar-4")}
        assert _sweep(h, NOW + timedelta(hours=10)) == 0


class TestTheRoutes:
    def test_a_group_states_its_shares_and_reads_what_applies(self, h):
        r = h.client.put("/v1/admin/resource-groups/team/approval-reminders",
                         json={"approval_reminder_percent": 25, "approval_escalation_percent": 60},
                         headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["approval_reminder_percent"], body["approval_escalation_percent"]) == (25, 60)
        assert (body["effective_reminder_percent"], body["effective_reminder_source"]) == (25, "resource_group")
        got = h.client.get("/v1/admin/resource-groups/sys/approval-window", headers=h.headers("t1")).json()
        assert (got["effective_reminder_percent"], got["effective_reminder_source"]) == (50, "platform")
        assert got["effective_escalation_percent"] == 80 and got["platform_default_seconds"] == 86_400

    @pytest.mark.parametrize("body", [
        {"approval_reminder_percent": 80, "approval_escalation_percent": 50},
        {"approval_reminder_percent": 100},
        {"approval_reminder_percent": 10, "extra": 1},
    ])
    def test_a_share_that_cannot_hold_is_refused(self, h, body):
        r = h.client.put("/v1/admin/resource-groups/team/approval-reminders", json=body, headers=h.headers("t1"))
        assert r.status_code == 422, r.text

    def test_the_tenant_default_is_writable_checked_and_clearable(self, h):
        r = h.client.patch("/v1/admin/tenants/current", json={"default_approval_reminder_percent": 30,
                                                              "default_approval_escalation_percent": 70},
                           headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["default_approval_reminder_percent"] == 30
        bad = h.client.patch("/v1/admin/tenants/current", json={"default_approval_escalation_percent": 20},
                             headers=h.headers("t1"))
        assert bad.status_code == 422 and bad.json()["detail"]["code"] == "approval_reminders_invalid"
        cleared = h.client.patch("/v1/admin/tenants/current", json={"default_approval_reminder_percent": None},
                                 headers=h.headers("t1"))
        assert cleared.status_code == 200 and cleared.json()["default_approval_reminder_percent"] is None


class TestTheContractCarriesThem:
    def test_the_closure_carries_the_stated_shares_only(self, h):
        from app.services.ai_system_closure import resolve_and_hash

        s = h.Factory()
        try:
            system = s.query(ResourceGroup).filter_by(id="sys").one()
            closure, digest = resolve_and_hash(s, system)
            assert "approval_reminders" not in closure
            s.query(ResourceGroup).filter_by(id="org").one().approval_escalation_percent = 60
            s.flush()
            stated, stated_digest = resolve_and_hash(s, system)
            assert stated["approval_reminders"] == {"reminder_percent": None, "escalation_percent": 60}
            assert stated_digest != digest
        finally:
            s.rollback()
            s.close()
