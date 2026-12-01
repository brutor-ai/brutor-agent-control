# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Gate exceptions: `/v1/admin/ai-systems/{ai_system_id}/gate-exceptions`.

What is worth defending:

  * **An exception lowers the production floor to `bound_key`**, for the
    system and every group below it, until it expires or is revoked; the
    source names it.
  * **Bounded**: at most 180 days, never on a high-risk chain, one active
    exception per system, only on an AI System of the caller's tenant.
  * **Revoking keeps the row** (it is evidence); a second revocation is a
    conflict.
  * **Permissions and audit**: read with `identity_policy:read`, grant and
    revoke with `identity_policy:manage`, each audited.
  * **Reminders**: an Inbox item (category `identity`) 14 days before the
    expiry, or at grant when fewer remain, raised once; a critical one when
    the exception lapses, raised once; none for a revoked exception.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.ai_system_gate_exception import AISystemGateException
from app.database.models.assurance_inbox import INBOX_CATEGORIES, AssuranceInboxItem
from app.services import gate_exception_reminders as reminders
from tests.test_identity_policy_routes import _audit_rows, _exception, _get, _group, _now, _profile, harness_on

JUSTIFICATION = "The partner's runners have no workload identity until their Q1 platform move"


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "p2_s5_exceptions")


def _url(sid, xid=None):
    base = f"/v1/admin/ai-systems/{sid}/gate-exceptions"
    return f"{base}/{xid}" if xid else base


def _grant(h, sid, *, days=30, headers=None, **body):
    payload = {
        "requirement": "workload_identity_enforced",
        "granted_level": "bound_key",
        "justification": JUSTIFICATION,
        "expires_at": (_now() + timedelta(days=days)).isoformat(),
    }
    payload.update(body)
    return h.client.post(_url(sid), json=payload, headers=headers or h.headers())


def _items(h, fingerprint_prefix):
    s = h.Factory()
    try:
        return [i for i in s.query(AssuranceInboxItem).all() if i.fingerprint.startswith(fingerprint_prefix)]
    finally:
        s.close()


def _sweep(h, *, now=None):
    s = h.Factory()
    try:
        raised = reminders.sweep(s, now=now)
        s.commit()
        return raised
    finally:
        s.close()


class TestGrant:
    def test_a_grant_lowers_the_floor_of_the_system_and_below(self, h):
        sid = _group(h, "sys-a", ai_system=True, stage="active", tier="limited")
        child = _group(h, "rg-a-team", parent=sid)
        assert _get(h, sid).json()["effective"]["min_assurance"] == "workload"
        r = _grant(h, sid)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["ai_system_id"] == sid and body["active"] is True
        assert body["requirement"] == "workload_identity_enforced" and body["granted_level"] == "bound_key"
        assert body["granted_by"] == "admin_t1" and body["justification"] == JUSTIFICATION
        assert body["revoked_at"] is None
        for gid in (sid, child):
            policy = _get(h, gid).json()
            assert policy["effective"]["min_assurance"] == "bound_key", gid
            assert policy["effective"]["max_key_ttl_days"] == 90, gid
            assert policy["sources"]["min_assurance"]["lowered_by_exception"] is True, gid
        (row,) = _audit_rows(h, "ai_system.gate_exception.grant")
        assert row.resource_id == sid and row.details["exception_id"] == body["id"]

    def test_the_list_shows_every_exception(self, h):
        sid = _group(h, "sys-l", ai_system=True, stage="active")
        _exception(h, sid, xid="gex-old", revoked=True)
        new = _grant(h, sid).json()["id"]
        body = h.client.get(_url(sid), headers=h.headers()).json()
        assert body["total"] == 2
        by_id = {i["id"]: i for i in body["items"]}
        assert by_id["gex-old"]["active"] is False and by_id["gex-old"]["revoked_by"] == "admin_t1"
        assert by_id[new]["active"] is True

    @pytest.mark.parametrize("days", [-1, 181])
    def test_the_window_is_bounded(self, h, days):
        sid = _group(h, f"sys-w{days}", ai_system=True, stage="active")
        r = _grant(h, sid, days=days)
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "exception_window_invalid"

    def test_a_high_risk_chain_gets_none(self, h):
        parent = _group(h, "sys-hr-parent", ai_system=True, stage="active", tier="unacceptable")
        sid = _group(h, "sys-hr-child", ai_system=True, stage="active", parent=parent)
        for target in (parent, sid):
            r = _grant(h, target)
            assert r.status_code == 422, r.text
            assert r.json()["detail"]["code"] == "exception_not_allowed_for_high_risk"

    def test_a_korean_high_impact_chain_gets_none(self, h):
        parent = _profile(h, _group(h, "sys-kr-parent", ai_system=True, stage="active", tier="limited"),
                          {"korea": {"classification": "high_impact"}})
        sid = _group(h, "sys-kr-child", ai_system=True, stage="active", parent=parent)
        for target in (parent, sid):
            r = _grant(h, target)
            assert r.status_code == 422, r.text
            assert r.json()["detail"]["code"] == "exception_not_allowed_for_high_risk"

    def test_one_active_exception_per_system(self, h):
        sid = _group(h, "sys-one", ai_system=True, stage="active")
        assert _grant(h, sid).status_code == 201
        r = _grant(h, sid)
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "exception_exists"

    def test_an_expired_exception_does_not_block_a_new_one(self, h):
        sid = _group(h, "sys-exp", ai_system=True, stage="active")
        _exception(h, sid, days=-1)
        assert _get(h, sid).json()["effective"]["min_assurance"] == "workload"
        assert _grant(h, sid).status_code == 201

    def test_the_body_is_checked(self, h):
        sid = _group(h, "sys-body", ai_system=True, stage="active")
        assert _grant(h, sid, justification="too short").status_code == 422
        assert _grant(h, sid, justification="x" * 4001).status_code == 422
        assert _grant(h, sid, granted_level="key").status_code == 422
        assert _grant(h, sid, requirement="owner_set").status_code == 422
        assert _grant(h, sid, extra=True).status_code == 422

    def test_only_an_ai_system_of_the_tenant(self, h):
        team = _group(h, "rg-team")
        other = _group(h, "sys-t2", tenant="t2", ai_system=True, stage="active")
        assert _grant(h, team).status_code == 404
        assert _grant(h, other).status_code == 404
        assert h.client.get(_url(other), headers=h.headers()).status_code == 404

    def test_permissions(self, h):
        sid = _group(h, "sys-perm", ai_system=True, stage="active")
        reader = h.limited_headers("t1", [Permission.IDENTITY_POLICY_READ])
        assert h.client.get(_url(sid), headers=reader).status_code == 200
        assert _grant(h, sid, headers=reader).status_code == 403
        nobody = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        assert h.client.get(_url(sid), headers=nobody).status_code == 403


class TestRevoke:
    def test_revoking_keeps_the_row_and_restores_the_floor(self, h):
        sid = _group(h, "sys-rev", ai_system=True, stage="active")
        xid = _grant(h, sid).json()["id"]
        r = h.client.delete(_url(sid, xid), headers=h.headers())
        assert r.status_code == 204, r.text
        assert _get(h, sid).json()["effective"]["min_assurance"] == "workload"
        s = h.Factory()
        try:
            row = s.get(AISystemGateException, xid)
            assert row.revoked_at is not None and row.revoked_by == "admin_t1"
        finally:
            s.close()
        assert _audit_rows(h, "ai_system.gate_exception.revoke")[0].details["exception_id"] == xid
        r = h.client.delete(_url(sid, xid), headers=h.headers())
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "exception_not_active"

    def test_an_expired_exception_is_not_active(self, h):
        sid = _group(h, "sys-rev-exp", ai_system=True, stage="active")
        xid = _exception(h, sid, days=-1)
        r = h.client.delete(_url(sid, xid), headers=h.headers())
        assert r.status_code == 409
        assert r.json()["detail"]["code"] == "exception_not_active"

    def test_unknown_or_another_systems_exception(self, h):
        sid = _group(h, "sys-x", ai_system=True, stage="active")
        other = _group(h, "sys-y", ai_system=True, stage="active")
        xid = _exception(h, other)
        assert h.client.delete(_url(sid, "gex-none"), headers=h.headers()).status_code == 404
        assert h.client.delete(_url(sid, xid), headers=h.headers()).status_code == 404

    def test_revoking_needs_manage(self, h):
        sid = _group(h, "sys-rp", ai_system=True, stage="active")
        xid = _exception(h, sid)
        reader = h.limited_headers("t1", [Permission.IDENTITY_POLICY_READ])
        assert h.client.delete(_url(sid, xid), headers=reader).status_code == 403


class TestReminders:
    def test_a_short_grant_is_reminded_at_once(self, h):
        sid = _group(h, "sys-short", ai_system=True, stage="active")
        xid = _grant(h, sid, days=10).json()["id"]
        (item,) = _items(h, f"identity:exception_expiring:{sid}:{xid}")
        assert item.category == "identity" and item.severity == "warning"
        assert item.ai_system_id == sid
        labels = [a["label"] for a in item.evidence["actions"]]
        assert labels == ["Move the system to workload identity", "Grant a new exception"]
        s = h.Factory()
        try:
            assert s.get(AISystemGateException, xid).reminded_at is not None
        finally:
            s.close()
        assert _sweep(h) == 0

    def test_a_long_grant_is_reminded_14_days_ahead_once(self, h):
        sid = _group(h, "sys-long", ai_system=True, stage="active")
        xid = _grant(h, sid, days=60).json()["id"]
        assert _items(h, "identity:") == []
        assert _sweep(h) == 0
        assert _sweep(h, now=_now() + timedelta(days=47)) == 1
        assert len(_items(h, f"identity:exception_expiring:{sid}:{xid}")) == 1
        assert _sweep(h, now=_now() + timedelta(days=48)) == 0

    def test_a_lapse_is_critical_and_raised_once(self, h):
        sid = _group(h, "sys-lapse", ai_system=True, stage="active")
        xid = _exception(h, sid, days=-1)
        assert _sweep(h) == 1
        (item,) = _items(h, f"identity:exception_lapsed:{sid}:{xid}")
        assert item.severity == "critical" and item.category == "identity"
        assert _sweep(h) == 0

    def test_a_revoked_exception_raises_nothing(self, h):
        sid = _group(h, "sys-quiet", ai_system=True, stage="active")
        _exception(h, sid, days=3, revoked=True)
        _exception(h, sid, xid="gex-lapsed-revoked", days=-2, revoked=True)
        assert _sweep(h) == 0
        assert _items(h, "identity:") == []

    def test_the_sweep_runs_on_the_assurance_tick_under_its_own_lease(self):
        import pathlib

        src = (pathlib.Path(__file__).resolve().parents[1]
               / "app/services/ai_system_response/assurance_scheduler.py").read_text()
        assert "gate_exception_reminders.LEASE_NAME" in src
        assert reminders.LEASE_NAME == "gate_exception_reminders"


class TestVocabulary:
    def test_the_inbox_knows_the_category(self):
        assert reminders.INBOX_CATEGORY_IDENTITY in INBOX_CATEGORIES
        assert INBOX_CATEGORIES[-1] == "agent"
