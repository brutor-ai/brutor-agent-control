# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The judged-evidence seal retry on Postgres.

What SQLite cannot show: the lookup of a record the core already holds reads
`action_records.record ->> 'action_id'` (JSONB); a due row another session
holds locked is skipped by the retry pass (`FOR UPDATE SKIP LOCKED`), not
waited for; the due-row and backlog indexes are partial on the seal state;
and the checks of the schema refuse a pending row without a next attempt.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from ulid import ULID

from app.database.models.action_record import ActionRecord
from app.database.models.ai_system_run import AISystemRun
from app.database.models.assurance_check import AssuranceCheck, AssuranceCheckResult, compute_spec_hash
from app.database.models.evidence_log import EvidenceLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.compliance import judged
from tests import compliance_evidence_fakes as fakes
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)",
)

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


def _seed(session):
    session.add(ResourceGroup(
        id="sys-pg", tenant_id="t1", name="sys-pg", description="", hierarchy_level=0,
        inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
    ))
    session.add(EvidenceLog(log_id="log-pg", tenant_id="t1", next_seq=1, tree_size=1, kid="k" * 64))


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("judged_seal_retry"):
        h = build_admin_harness([], database_url=url)
        h.seed(_seed)
        yield h
        h.close()


@pytest.fixture(autouse=True)
def core(monkeypatch):
    return fakes.install(monkeypatch)


@pytest.fixture(autouse=True)
def best_effort(monkeypatch):
    monkeypatch.setenv("BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY", "best_effort")


@pytest.fixture
def db(harness):
    s = harness.Factory()
    yield s
    s.rollback()
    s.close()


def _check(s):
    evaluator = {"rubric": "Clear?", "model_ref": "m", "sample_rate": 1.0, "template": "notice_clear"}
    spec = {"scope": {}, "tier": "semantic", "evaluator": evaluator, "output": "boolean", "trigger": "batch",
            "threshold": None}
    row = AssuranceCheck(
        id=f"chk-{ULID()}", tenant_id="t1", name=f"c-{uuid.uuid4().hex[:6]}", version=1,
        spec_hash=compute_spec_hash(spec), scope={}, tier="semantic", evaluator=evaluator, output="boolean",
        trigger="batch", threshold=None, route_to_inbox=True, enabled=True,
    )
    s.add(row)
    s.flush()
    return row


def _verdict(s, check, at):
    run = AISystemRun(
        id=f"run-{ULID()}", tenant_id="t1", root_task_id=f"task-{uuid.uuid4().hex[:8]}", ai_system_id="sys-pg",
        started_at=at - timedelta(minutes=5), ended_at=at, terminal_state="completed", finalized_by="explicit",
        total_cost_usd=0,
    )
    s.add(run)
    s.flush()
    result = AssuranceCheckResult(
        id=f"ckr-{ULID()}", tenant_id="t1", check_id=check.id, check_version=1, run_id=run.id,
        value={"value": True}, evidence={"run_id": run.id}, evaluator_fingerprint="e" * 64, backtest=False,
        evaluated_at=at,
    )
    s.add(result)
    s.flush()
    judged.seal_assessment(s, check, result, root_task_id=run.root_task_id, ai_system_id="sys-pg", now=at)
    return result


def test_a_record_the_core_holds_is_found_by_its_action_id_in_jsonb(db, core):
    core.mode = fakes.MODE_UNREACHABLE
    check = _check(db)
    result = _verdict(db, check, NOW)
    db.add(ActionRecord(
        record_id="ab" * 32, tenant_id="t1", log_id="log-pg", seq=int(uuid.uuid4().int % 10**9),
        ai_system_id="sys-pg", verdict="assessment", kind="fyi", surface="control_plane",
        timestamp=NOW + timedelta(seconds=2), statement=b"s", kid="k" * 64,
        record={"action_id": f"ai.brutor.assessment/{result.id}", "verdict": "assessment"},
    ))
    db.commit()
    core.reset()
    judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
    assert core.seal_calls == []
    db.refresh(result)
    assert result.seal_state == "sealed" and result.evidence["assessment_record_id"] == "ab" * 32


def test_a_row_another_session_holds_is_skipped_not_waited_for(harness, db, core):
    core.mode = fakes.MODE_UNREACHABLE
    check = _check(db)
    held = _verdict(db, check, NOW - timedelta(hours=2))
    free = _verdict(db, check, NOW - timedelta(hours=2, minutes=1))
    db.commit()
    core.reset()
    other = harness.Factory()
    try:
        other.execute(text("SET lock_timeout = '2s'"))
        other.query(AssuranceCheckResult).filter(AssuranceCheckResult.id == held.id).with_for_update().one()
        db.execute(text("SET lock_timeout = '2s'"))
        judged.retry_due_seals(db, now=NOW)
        sent = [r["action_id"] for r in core.records("ai.brutor.assessment")]
        assert f"ai.brutor.assessment/{free.id}" in sent
        assert f"ai.brutor.assessment/{held.id}" not in sent
    finally:
        other.rollback()
        other.close()


def test_the_due_and_backlog_indexes_are_partial(harness):
    with harness.Factory() as s:
        rows = dict(s.execute(text(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'assurance_check_results' "
            "AND indexname IN ('ix_ckr_seal_due', 'ix_ckr_seal_backlog')"
        )).all())
    assert "WHERE ((seal_state)::text = 'pending'::text)" in rows["ix_ckr_seal_due"]
    assert "WHERE" in rows["ix_ckr_seal_backlog"] and "exhausted" in rows["ix_ckr_seal_backlog"]


def test_a_pending_row_without_a_next_attempt_is_refused(harness, db):
    from sqlalchemy.exc import IntegrityError

    check = _check(db)
    db.commit()
    with harness.Factory() as s:
        s.add(AssuranceCheckResult(
            id=f"ckr-{ULID()}", tenant_id="t1", check_id=check.id, check_version=1, run_id=f"run-{ULID()}",
            value={"value": True}, evidence={}, evaluator_fingerprint="e" * 64, backtest=False,
            seal_state="pending", seal_next_attempt_at=None,
        ))
        with pytest.raises(IntegrityError):
            s.flush()
