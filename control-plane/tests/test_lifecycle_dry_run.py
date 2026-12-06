# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/admin/ai-systems/{id}/lifecycle?dry_run=true`: the lifecycle gate
asked about a move without making it (`brutor systems lifecycle --check`).

What is worth defending:

  * **The same decision.** A dry run is decided over the same inputs and the
    same checks as the move itself (the named approver, the successor, the
    stage-skip rule): a check that said yes to a move the gate then refuses
    would make the release step a coin toss.
  * **Nothing changes.** The stage, the lifecycle history and the audit log
    are as they were, allowed or not.
  * **A refusal is an answer, not an error.** The dry run answers 200 with
    `decision.allowed` false and every unmet requirement; the move itself
    still answers 409 `lifecycle_gate_refused` with the same decision.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import pytest

from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_lifecycle_event import AISystemLifecycleEvent
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness

TENANT = "t1"
READY = "sys-ready"
BARE = "sys-bare"


@pytest.fixture()
def harness():
    h = build_admin_harness(
        [create_ai_system_contracts_router(BrutorLogger("lifecycle-dry-run-tests"))],
        logger_name="lifecycle-dry-run-tests",
    )

    def seed(s):
        s.add(ResourceGroup(
            id=READY, tenant_id=TENANT, name="Ready system", description="a", hierarchy_level=0,
            inherit_resources=True, is_active=True, is_system=False,
            group_type=GroupType.AI_SYSTEM, lifecycle_stage="active",
            owner="ops@example", intended_use="Answer questions",
        ))
        # No owner, no intended use: proposed -> approved has unmet requirements.
        s.add(ResourceGroup(
            id=BARE, tenant_id=TENANT, name="Bare system", description="b", hierarchy_level=0,
            inherit_resources=True, is_active=True, is_system=False,
            group_type=GroupType.AI_SYSTEM, lifecycle_stage="proposed",
        ))

    h.seed(seed)
    yield h
    h.close()


def _url(sid: str, dry_run: bool = True) -> str:
    return f"/v1/admin/ai-systems/{sid}/lifecycle" + ("?dry_run=true" if dry_run else "")


def _stage(h, sid: str) -> str:
    s = h.Factory()
    try:
        return s.get(ResourceGroup, sid).lifecycle_stage
    finally:
        s.close()


def _records(h, sid: str) -> tuple[int, int]:
    s = h.Factory()
    try:
        events = s.query(AISystemLifecycleEvent).filter_by(ai_system_id=sid).count()
        audits = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == "ai_system_lifecycle_transition")
            .count()
        )
        return events, audits
    finally:
        s.close()


def test_an_allowed_move_is_answered_and_not_made(harness):
    r = harness.client.post(_url(READY), json={"to_stage": "approved"}, headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True
    assert body["decision"]["allowed"] is True
    assert body["from_stage"] == "active" and body["to_stage"] == "approved"
    assert body["approved_by"] == f"admin_{TENANT}" and body["recorded_by"] == f"admin_{TENANT}"
    assert _stage(harness, READY) == "active"
    assert _records(harness, READY) == (0, 0)


def test_a_refused_move_is_a_200_with_every_unmet_requirement(harness):
    r = harness.client.post(_url(BARE), json={"to_stage": "approved"}, headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    decision = r.json()["decision"]
    assert decision["allowed"] is False
    unmet = {q["key"] for q in decision["unmet"]}
    assert {"owner_set", "intended_use_set"} <= unmet, unmet
    assert all(q["satisfied"] is False for q in decision["unmet"])
    assert _stage(harness, BARE) == "proposed"
    assert _records(harness, BARE) == (0, 0)


def test_the_dry_run_and_the_move_decide_alike(harness):
    checked = harness.client.post(_url(BARE), json={"to_stage": "approved"}, headers=harness.headers(TENANT))
    moved = harness.client.post(_url(BARE, dry_run=False), json={"to_stage": "approved"},
                                headers=harness.headers(TENANT))
    assert moved.status_code == 409, moved.text
    refusal = moved.json()["detail"]
    assert refusal["code"] == "lifecycle_gate_refused"
    assert refusal["decision"] == checked.json()["decision"]


def test_a_stage_skip_is_refused_by_the_dry_run_too(harness):
    r = harness.client.post(_url(BARE), json={"to_stage": "retired"}, headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    decision = r.json()["decision"]
    assert decision["allowed"] is False
    assert [q["key"] for q in decision["unmet"]] == ["valid_transition"]
    assert _stage(harness, BARE) == "proposed"


def test_the_inputs_of_the_move_count(harness):
    # active -> deprecated needs a successor or an explicit "none": the dry
    # run reads it from the same body the move would send.
    without = harness.client.post(_url(READY), json={"to_stage": "deprecated"}, headers=harness.headers(TENANT))
    assert without.status_code == 200, without.text
    assert "successor_named" in {q["key"] for q in without.json()["decision"]["unmet"]}
    stated = harness.client.post(
        _url(READY), json={"to_stage": "deprecated", "no_successor": True}, headers=harness.headers(TENANT)
    )
    assert stated.status_code == 200, stated.text
    assert "successor_named" not in {q["key"] for q in stated.json()["decision"]["unmet"]}
    assert _stage(harness, READY) == "active"


def test_an_unknown_stage_is_still_a_422(harness):
    r = harness.client.post(_url(READY), json={"to_stage": "shipped"}, headers=harness.headers(TENANT))
    assert r.status_code == 422, r.text


def test_a_move_without_dry_run_answers_dry_run_false(harness):
    r = harness.client.post(_url(READY, dry_run=False), json={"to_stage": "approved"},
                            headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    assert r.json()["dry_run"] is False
    assert _stage(harness, READY) == "approved"
