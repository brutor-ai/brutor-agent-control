# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
How long a dispatched A2A step waits for its task's terminal state.

An A2A step whose reply carries no terminal task state stays pending (a run
policy treats it as not having succeeded, and as possibly having happened).
After the AI System's pending timeout its event is final `error` with the
reason `a2a_pending_timeout`. The platform default is one hour; an AI System
may set 60 s to 24 h, and `null` restores the default.

* The setting is on the AI System (`PATCH /v1/admin/resource-groups/{id}`),
  bounded at the request and in the schema, and the change is in the
  administrator's audit trail.
* A set timeout is part of the AI System's contract; a system on the default
  keeps its contract hash.
* The run's events show the reason.
* The vocabulary is the shared fixture's.
"""

from __future__ import annotations

import json

import pytest

from app.api.v1.endpoints.admin.resource_groups import create_resource_groups_router
from app.constants import run_policies as vocab
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.usage_limit_enforcer import UsageLimitEnforcer
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture()
def h():
    log = BrutorLogger("test-a2a-pending-timeout")
    harness = build_admin_harness([create_resource_groups_router(UsageLimitEnforcer(logger=log), log)],
                                  logger_name="test-a2a-pending-timeout")
    harness.seed(lambda s: s.add(ResourceGroup(
        id="sys-a", tenant_id="t1", name="sys-a", description="a", hierarchy_level=0, inherit_resources=True,
        is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
    )))
    yield harness
    harness.close()


def _patch(h, value):
    return h.client.patch("/v1/admin/resource-groups/sys-a", json={"a2a_pending_timeout_seconds": value},
                          headers=h.headers())


def _stored(h):
    s = h.Factory()
    try:
        return s.get(ResourceGroup, "sys-a").a2a_pending_timeout_seconds
    finally:
        s.close()


def test_the_default_and_the_bounds():
    assert vocab.A2A_PENDING_TIMEOUT_DEFAULT_SECS == 3600
    assert vocab.A2A_PENDING_TIMEOUT_RANGE_SECS == (60, 86_400)
    assert vocab.RUN_EVENT_FINAL_REASONS == ("a2a_pending_timeout", "batch_expired")


def test_the_vocabulary_is_the_shared_fixtures():
    from tests.core_repo import core_repo_path

    path = core_repo_path() / "tests" / "fixtures" / "run_policy_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run policy fixture is required")
    constants = json.loads(path.read_text())["constants"]
    assert constants["a2a_pending_timeout_default_secs"] == vocab.A2A_PENDING_TIMEOUT_DEFAULT_SECS
    assert tuple(constants["a2a_pending_timeout_range_secs"]) == vocab.A2A_PENDING_TIMEOUT_RANGE_SECS
    assert tuple(constants["final_reasons"]) == vocab.RUN_EVENT_FINAL_REASONS


def test_set_shown_audited_and_reset(h):
    r = _patch(h, 600)
    assert r.status_code == 200, r.text
    assert r.json()["a2a_pending_timeout_seconds"] == 600 and _stored(h) == 600
    s = h.Factory()
    rows = [r for r in s.query(TenantAdminAuditLog).all()
            if "a2a_pending_timeout_seconds" in json.dumps(r.details, default=str)]
    s.close()
    assert rows, "the change is in the audit trail"
    assert _patch(h, None).status_code == 200 and _stored(h) is None


@pytest.mark.parametrize(("value", "ok"), [(60, True), (86_400, True), (59, False), (86_401, False), (0, False)])
def test_bounds_at_the_request(h, value, ok):
    assert (_patch(h, value).status_code == 200) is ok


def test_the_idle_window_is_applied_too(h):
    r = h.client.patch("/v1/admin/resource-groups/sys-a", json={"run_idle_timeout_seconds": 900}, headers=h.headers())
    assert r.status_code == 200 and r.json()["run_idle_timeout_seconds"] == 900


def test_in_the_contract_only_when_set():
    from app.database.models.resource_group import ResourceGroup as RG
    from app.services.ai_system_closure import resolve_closure
    from tests.test_ai_system_contract_services import make_system, open_db

    column = RG.__table__.c.a2a_pending_timeout_seconds
    assert column.nullable is True and "3600" in column.comment
    (check,) = [c for c in RG.__table__.constraints if c.name == "ck_resource_groups_a2a_pending_timeout"]
    assert "BETWEEN 60 AND 86400" in str(check.sqltext)
    for db in open_db():
        system = make_system(db)
        assert "a2a_pending_timeout_seconds" not in resolve_closure(db, system)
        system.a2a_pending_timeout_seconds = 600
        db.flush()
        assert resolve_closure(db, system)["a2a_pending_timeout_seconds"] == 600
