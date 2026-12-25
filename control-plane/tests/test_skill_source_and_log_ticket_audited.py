# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A reported skill-source sync failure and an issued log-tail ticket are in
the administrator's audit trail (`app.services.admin_audit`). The ticket
itself never is: it opens the stream, so it is not written down anywhere.
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin import system_logs_ws
from app.api.v1.endpoints.admin.skill_sources import create_skill_sources_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.skill_source import SkillSource
from tests.admin_endpoint_harness import build_admin_harness
from tests.principal_matrix import community_principals


@pytest.fixture()
def h():
    log = BrutorLogger("t")
    harness = build_admin_harness(
        [create_skill_sources_admin_router(log), system_logs_ws.create_system_logs_ws_router(log)]
    )
    yield harness
    harness.close()


def _trail(h, action):
    with h.Factory() as s:
        return [
            {"resource_type": r.resource_type, "resource_id": r.resource_id, "tenant_id": r.tenant_id,
             "success": r.success, "details": r.details}
            for r in s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == action).all()
        ]


def test_a_reported_sync_failure_is_audited_with_the_change(h):
    h.seed(lambda s: s.add(SkillSource(id="sks-1", tenant_id="t1", name="src", repo_url="https://github.com/o/r")))
    r = h.client.post("/v1/admin/skill-sources/sks-1/sync-error", json={"message": "clone failed"},
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    [row] = _trail(h, "skill_source_sync_error")
    assert (row["resource_type"], row["resource_id"], row["tenant_id"]) == ("skill_source", "sks-1", "t1")
    assert row["details"]["changes"]["status"]["after"] == "failed"
    assert row["details"]["changes"]["sync_error"] == {"before": None, "after": "clone failed"}


def test_an_unknown_source_is_not_recorded(h):
    r = h.client.post("/v1/admin/skill-sources/sks-nope/sync-error", json={"message": "x"}, headers=h.headers("t1"))
    assert r.status_code == 404
    assert _trail(h, "skill_source_sync_error") == []


def test_issuing_a_log_tail_ticket_is_audited_without_the_ticket(h):
    # The ticket is the installation operator's: here the administrator of an
    # installation without a system administrator.
    headers = h.headers("t1")
    with community_principals():
        r = h.client.post("/v1/admin/system/logs/tail/ticket", headers=headers)
    assert r.status_code == 201, r.text
    ticket = r.json()["ticket"]
    [row] = _trail(h, "system_logs_tail_ticket_issue")
    assert row["resource_type"] == "admin_stream_ticket" and row["tenant_id"] == "t1"
    assert row["details"]["after"]["stream"] == system_logs_ws.STREAM_SYSTEM_LOGS_TAIL
    assert ticket not in repr(row)
