# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Declaring, editing and withdrawing an incident window is in the
administrator's audit trail, with the window before and after the change.
Postgres (`BRUTOR_PG_TESTS=1`): the window's run count is Postgres SQL.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_incident_windows import create_ai_system_incident_windows_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.evidence import core_client
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.compliance_evidence_fakes import FakeCore


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_pg_database("adminaudit_iw")


@pytest.fixture(scope="module")
def h(database_url):
    mp = pytest.MonkeyPatch()
    mp.setattr(core_client, "seal", FakeCore().seal)
    harness = build_admin_harness(
        [create_ai_system_incident_windows_router(BrutorLogger("t"))], database_url=database_url,
    )
    harness.seed(lambda s: s.add(ResourceGroup(
        id="sys-iw", tenant_id="t1", name="sys-iw", description="d", hierarchy_level=0,
        inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
        system_kind="agent", owner="team", intended_use="x", lifecycle_stage="active",
    )))
    yield harness
    harness.close()
    mp.undo()


def _trail(h, action):
    s = h.Factory()
    try:
        return [(r.resource_type, r.resource_id, r.details)
                for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()]
    finally:
        s.close()


def _declare(h, url):
    now = datetime.now(timezone.utc)
    r = h.client.post(url, json={
        "starts_at": (now - timedelta(hours=5)).isoformat(), "ends_at": (now - timedelta(hours=1)).isoformat(),
        "cause_category": "maintenance", "reason": "planned upgrade",
    }, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_a_window_is_audited_from_declaration_to_withdrawal(h):
    wid = _declare(h, "/v1/admin/ai-systems/sys-iw/incident-windows")
    [(kind, rid, d)] = [row for row in _trail(h, "incident_window_create") if row[1] == wid]
    assert kind == "incident_window" and d["before"] is None and d["after"]["reason"] == "planned upgrade"

    r = h.client.patch(f"/v1/admin/incident-windows/{wid}", json={"reason": "credits"}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    [(_, _, d)] = [row for row in _trail(h, "incident_window_update") if row[1] == wid]
    assert d["changes"]["reason"] == {"before": "planned upgrade", "after": "credits"}

    assert h.client.delete(f"/v1/admin/incident-windows/{wid}", headers=h.headers("t1")).status_code == 200
    [(_, _, d)] = [row for row in _trail(h, "incident_window_delete") if row[1] == wid]
    assert d["before"]["reason"] == "credits"


def test_a_tenant_wide_window_is_audited(h):
    wid = _declare(h, "/v1/admin/incident-windows")
    assert [row[1] for row in _trail(h, "incident_window_create")].count(wid) == 1


def test_a_refused_edit_is_not_recorded(h):
    wid = _declare(h, "/v1/admin/incident-windows")
    assert h.client.patch(f"/v1/admin/incident-windows/{wid}", json={}, headers=h.headers("t1")).status_code == 422
    assert [row for row in _trail(h, "incident_window_update") if row[1] == wid] == []
