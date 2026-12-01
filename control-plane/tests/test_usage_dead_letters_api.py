# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
System -> Usage Dead Letters: `/v1/admin/system/usage-dead-letters`.

A usage record the database kept refusing is set aside by the Core Gateway in
`usage_log_dead_letters`. An administrator lists, inspects and re-inserts it:

* the list and the record are the tenant's own (404 for another tenant's);
  records of no known tenant are the installation operator's;
* a re-insert writes the record (with corrections) to `usage_logs` and
  resolves the dead letter, in one transaction with its System audit row;
* it is idempotent: a request_id already in the ledger resolves as
  `already_in_ledger`, a resolved dead letter answers `already_resolved`, and
  neither inserts anything;
* a record the database refuses again answers 422 and stays open with the
  refusal; every attempt is audited;
* corrections are only the gateway's columns, never the tenant or an existing
  request_id;
* listing needs `system:read`, re-inserting `system:operate`.

On SQLite always, and on Postgres (the production dialect) with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api.v1.endpoints.admin.system_ops import create_system_ops_router
from app.composition.principals import PRINCIPALS
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.system_operation_log import SystemOperationLog
from app.database.models.usage_log import UsageLog
from app.database.models.usage_log_dead_letter import UsageLogDeadLetter
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/system/usage-dead-letters"


@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([create_system_ops_router(BrutorLogger("udl-tests"))])
        yield harness
        harness.close()
        return
    for url in throwaway_pg_database("udl_api"):
        if url is None:
            pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")
        harness = build_admin_harness(
            [create_system_ops_router(BrutorLogger("udl-tests"))], database_url=url
        )
        # The audit row's `ip` is an inet on Postgres: a client with an address.
        harness.client = TestClient(harness.app, client=("127.0.0.1", 50000))
        yield harness
        harness.close()


def usage_row(tenant: str, request_id: str, **over):
    row = {
        "tenant_id": tenant,
        "user_id": None,
        "group_id": None,
        "ancestry_path": None,
        "group_name": None,
        "resource_type": "llm",
        "resource_id": "model-1",
        "resource_name": None,
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
        "model_name": "gpt-test",
        "provider": "openai",
        "mcp_tool_name": None,
        "mcp_call_count": None,
        "mcp_execution_time_ms": None,
        "mcp_data_size_bytes": None,
        "estimated_cost": 0.01,
        "currency": "USD",
        "prompt_cost": None,
        "completion_cost": None,
        "request_id": request_id,
        "status_code": 200,
        "response_time_ms": 120,
        "http_method": "POST",
        "endpoint": "/v1/proxy/llm/chat/completions",
        "client_ip": None,
        "user_agent": None,
        "is_inherited": False,
        "inherited_from_group_id": None,
        "created_at": "2026-11-20T10:00:00Z",
    }
    row.update(over)
    return row


def dead_letter(h, tenant, row, *, error="null value in column \"resource_id\""):
    dl_id = f"udl-{uuid.uuid4().hex}"
    rid = row.get("request_id") if isinstance(row, dict) else None

    def seed(s):
        s.add(UsageLogDeadLetter(
            id=dl_id,
            tenant_id=tenant,
            request_id=rid,
            usage_row=row,
            error=error,
            attempts=8,
            first_failed_at=datetime.now(timezone.utc) - timedelta(hours=2),
            recorded_at=datetime.now(timezone.utc),
        ))
    h.seed(seed)
    return dl_id


def ledger_count(h, request_id):
    s = h.Factory()
    try:
        return s.execute(
            select(func.count()).select_from(UsageLog).where(UsageLog.request_id == request_id)
        ).scalar_one()
    finally:
        s.close()


def audits(h, dl_id):
    s = h.Factory()
    try:
        return [
            r.payload for r in s.execute(
                select(SystemOperationLog)
                .where(SystemOperationLog.scope_id == dl_id)
                .order_by(SystemOperationLog.created_at)
            ).scalars()
        ]
    finally:
        s.close()


def reinsert(h, dl_id, headers, corrections=None, reason="cause fixed upstream"):
    return h.client.post(
        f"{BASE}/{dl_id}/reinsert", headers=headers,
        json={"reason": reason, "corrections": corrections or {}},
    )


def rid():
    return f"req-{uuid.uuid4().hex[:12]}"


def test_the_list_is_the_tenants_own_and_counts_what_is_open(h):
    mine = dead_letter(h, "t1", usage_row("t1", rid()))
    theirs = dead_letter(h, "t2", usage_row("t2", rid()))
    r = h.client.get(BASE, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    ids = {i["id"] for i in r.json()["items"]}
    assert mine in ids and theirs not in ids
    assert r.json()["open"] >= 1
    item = next(i for i in r.json()["items"] if i["id"] == mine)
    assert item["decodes"] is True and item["model_name"] == "gpt-test"
    assert h.client.get(f"{BASE}/{theirs}", headers=h.headers("t1")).status_code == 404
    assert reinsert(h, theirs, h.headers("t1")).status_code == 404
    assert ledger_count(h, f"{theirs}") == 0


def test_inspect_shows_the_record_and_whether_the_ledger_has_it(h):
    request_id = rid()
    dl_id = dead_letter(h, "t1", usage_row("t1", request_id))
    r = h.client.get(f"{BASE}/{dl_id}", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["usage_row"]["request_id"] == request_id
    assert body["in_ledger"] is False and body["resolution"] is None
    assert body["attempts"] == 8


def test_a_reinsert_writes_the_record_once_and_a_repeat_writes_nothing(h):
    request_id = rid()
    dl_id = dead_letter(h, "t1", usage_row("t1", request_id))
    r = reinsert(h, dl_id, h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["outcome"] == "reinserted"
    detail = r.json()["dead_letter"]
    assert detail["resolution"] == "reinserted" and detail["in_ledger"] is True
    assert detail["resolved_by"]
    assert ledger_count(h, request_id) == 1

    again = reinsert(h, dl_id, h.headers("t1"))
    assert again.status_code == 200, again.text
    assert again.json()["outcome"] == "already_resolved"
    assert ledger_count(h, request_id) == 1, "a repeat inserts nothing"

    trail = audits(h, dl_id)
    assert [a["outcome"] for a in trail] == ["reinserted", "already_resolved"]
    assert trail[0]["reason"] == "cause fixed upstream"
    listed = h.client.get(BASE, params={"status": "resolved"}, headers=h.headers("t1")).json()
    assert dl_id in {i["id"] for i in listed["items"]}
    still_open = h.client.get(BASE, headers=h.headers("t1")).json()
    assert dl_id not in {i["id"] for i in still_open["items"]}


def test_a_record_already_in_the_ledger_resolves_without_an_insert(h):
    request_id = rid()
    row = usage_row("t1", request_id)
    dl_id = dead_letter(h, "t1", row)
    first = dead_letter(h, "t1", usage_row("t1", request_id, prompt_tokens=99))
    assert reinsert(h, first, h.headers("t1")).json()["outcome"] == "reinserted"
    r = reinsert(h, dl_id, h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["outcome"] == "already_in_ledger"
    assert ledger_count(h, request_id) == 1
    s = h.Factory()
    try:
        kept = s.execute(select(UsageLog.prompt_tokens).where(UsageLog.request_id == request_id)).scalar_one()
    finally:
        s.close()
    assert kept == 99, "the ledger's record is not overwritten"


def test_a_refused_reinsert_stays_open_is_audited_and_a_correction_lands_it(h):
    request_id = rid()
    dl_id = dead_letter(h, "t1", usage_row("t1", request_id, resource_id=None))
    r = reinsert(h, dl_id, h.headers("t1"))
    assert r.status_code == 422, r.text
    assert r.json()["outcome"] == "refused"
    assert "resource_id" in r.json()["error"].lower()
    detail = r.json()["dead_letter"]
    assert detail["resolution"] is None and detail["last_reinsert_error"]
    assert ledger_count(h, request_id) == 0

    fixed = reinsert(h, dl_id, h.headers("t1"), corrections={"resource_id": "model-1"},
                     reason="resource id restored from the proxy log")
    assert fixed.status_code == 200, fixed.text
    assert fixed.json()["outcome"] == "reinserted"
    assert fixed.json()["dead_letter"]["resolved_row"]["resource_id"] == "model-1"
    assert fixed.json()["dead_letter"]["last_reinsert_error"] is None
    assert ledger_count(h, request_id) == 1
    trail = audits(h, dl_id)
    assert [a["outcome"] for a in trail] == ["refused", "reinserted"]
    assert trail[1]["corrections"] == {"resource_id": "model-1"}


@pytest.mark.parametrize("corrections, says", [
    ({"no_such_column": 1}, "not a usage record column"),
    ({"tenant_id": "t2"}, "tenant cannot be changed"),
    ({"request_id": "req-other"}, "request_id cannot be changed"),
])
def test_a_correction_outside_the_record_is_refused(h, corrections, says):
    request_id = rid()
    dl_id = dead_letter(h, "t1", usage_row("t1", request_id))
    r = reinsert(h, dl_id, h.headers("t1"), corrections=corrections)
    assert r.status_code == 400, r.text
    assert says in r.json()["detail"]
    assert ledger_count(h, request_id) == 0
    assert ledger_count(h, "req-other") == 0
    detail = h.client.get(f"{BASE}/{dl_id}", headers=h.headers("t1")).json()
    assert detail["resolution"] is None


def test_a_reason_is_required(h):
    dl_id = dead_letter(h, "t1", usage_row("t1", rid()))
    r = h.client.post(f"{BASE}/{dl_id}/reinsert", headers=h.headers("t1"), json={"corrections": {}})
    assert r.status_code == 422


def test_a_member_the_request_does_not_have_is_refused_and_nothing_is_written(h):
    dl_id = dead_letter(h, "t1", usage_row("t1", rid(), resource_id=None))
    r = h.client.post(f"{BASE}/{dl_id}/reinsert", headers=h.headers("t1"),
                      json={"reason": "cause fixed upstream", "correction": {"resource_id": "model-1"}})
    assert r.status_code == 422 and r.json()["detail"][0]["loc"] == ["body", "correction"], r.text
    assert h.client.get(f"{BASE}/{dl_id}", headers=h.headers("t1")).json()["resolution"] is None


def test_reading_needs_system_read_and_reinserting_system_operate(h):
    dl_id = dead_letter(h, "t1", usage_row("t1", rid()))
    reader = h.limited_headers("t1", [Permission.SYSTEM_READ])
    assert h.client.get(BASE, headers=reader).status_code == 200
    assert reinsert(h, dl_id, reader).status_code == 403
    nobody = h.limited_headers("t1", [])
    assert h.client.get(BASE, headers=nobody).status_code == 403
    assert h.client.get(f"{BASE}/{dl_id}", headers=nobody).status_code == 403


def test_a_record_of_no_known_tenant_is_the_installation_operators(h):
    request_id = rid()
    dl_id = dead_letter(h, None, '{"tenant_id": "t1", "request_id": broken')
    if PRINCIPALS.has_platform_wide():
        # A tenant administrator does not see it; the system administrator does.
        assert h.client.get(BASE, params={"unattributed": "true"}, headers=h.headers("t1")).status_code == 403
        assert h.client.get(f"{BASE}/{dl_id}", headers=h.headers("t1")).status_code == 404
        operator = h.sys_headers()
        params = {"unattributed": "true", "tenant_id": "t1"}
        url_suffix = "?tenant_id=t1"
    else:
        operator = h.headers("t1")
        params = {"unattributed": "true"}
        url_suffix = ""
    listed = h.client.get(BASE, params=params, headers=operator)
    assert listed.status_code == 200, listed.text
    item = next(i for i in listed.json()["items"] if i["id"] == dl_id)
    assert item["decodes"] is False
    url = f"{BASE}/{dl_id}/reinsert{url_suffix}"
    no_tenant = h.client.post(url, headers=operator, json={"reason": "repaired by hand", "corrections": {}})
    assert no_tenant.status_code == 400 and "names no tenant" in no_tenant.json()["detail"]
    unknown = h.client.post(url, headers=operator, json={
        "reason": "repaired by hand", "corrections": {"tenant_id": "t-none", "request_id": request_id}})
    assert unknown.status_code == 400 and "no tenant" in unknown.json()["detail"]
    repaired = usage_row("t1", request_id)
    landed = h.client.post(url, headers=operator, json={"reason": "repaired by hand", "corrections": repaired})
    assert landed.status_code == 200, landed.text
    assert landed.json()["outcome"] == "reinserted"
    assert landed.json()["dead_letter"]["tenant_id"] == "t1"
    assert ledger_count(h, request_id) == 1
