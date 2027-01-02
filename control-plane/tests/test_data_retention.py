# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Data retention — policy and sweeper

The behaviours worth pinning are the ones that protect evidence:

  * a body window longer than the log window is rejected — rows would be
    deleted before their bodies were due;
  * the body pass removes content and marks the row, and never touches the
    record layer;
  * the row pass DECLARES what it deletes: one prune record per chain with
    the exact sequence runs and tail hashes, written in the same transaction;
  * a malformed policy enforces nothing rather than everything.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_feedback import AISystemRunFeedback
from app.database.models.audit_chain_prune import AuditChainPrune, REASON_RETENTION
from app.database.models.proxy_log import ProxyLog
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.tenant import Tenant
from app.services.data_retention.policy import effective_policy, retention_disclosure
from app.database.models.batch_job import BatchJob
from app.database.models.batch_request import BatchRequest
from app.services.data_retention.sweeper import (
    _runs_from_seqs,
    prune_log_rows,
    prune_run_history_rows,
    prune_run_rows,
    scrub_batch_bodies,
    scrub_bodies,
    sweep_tenant,
)
from tests.admin_endpoint_harness import build_admin_harness

# Every prune is sealed by the Core Gateway before rows go; here a fake gateway seals.
pytestmark = pytest.mark.usefixtures("fake_prune_sealer")

TENANT = "t1"



@pytest.fixture(autouse=True)
def every_audit_row_is_written(monkeypatch):
    """These tests are about the prune, not the day close: every audit row
    the gateways accepted is in the database (the watermark is the present)."""
    monkeypatch.setattr("app.services.cost_rollup.audit_written_through", lambda now: now)


@pytest.fixture()
def h():
    harness = build_admin_harness([], logger_name="test-retention")
    yield harness
    harness.close()


def _log(tenant, *, age_days, chain=None, seq=None, body="hello", **over):
    now = datetime.now(timezone.utc)
    v = dict(
        id=f"plog-{uuid.uuid4().hex[:12]}",
        tenant_id=tenant,
        proxy_type="llm",
        end_user_session_id="sess-1",
        http_method="POST",
        endpoint="/v1/chat",
        success=True,
        timestamp=now - timedelta(days=age_days),
        created_at=now - timedelta(days=age_days),
        request_body_preview=body,
        response_body_preview=body and body.upper(),
        request_headers='{"x": "y"}',
        chain_id=chain,
        chain_seq=seq,
        row_hash=f"h{seq}" if seq is not None else None,
    )
    v.update(over)
    return ProxyLog(**v)


# --- policy ---------------------------------------------------------------

def test_body_window_may_not_exceed_log_window():
    with pytest.raises(ValidationError):
        DataRetentionPolicy(body_days=90, log_days=30)
    DataRetentionPolicy(body_days=30, log_days=90)  # fine


def test_skill_content_is_not_stored_by_default():
    assert DataRetentionPolicy().store_skill_content is False
    assert DataRetentionPolicy(store_bodies="full").store_skill_content is False
    assert DataRetentionPolicy(store_skill_content=True).store_skill_content is True
    with pytest.raises(ValidationError):
        DataRetentionPolicy(store_skill_content="sometimes")


def test_malformed_policy_enforces_nothing():
    t = Tenant(id="tenant-x", name="tenant-x")
    t.data_retention = {"store_bodies": "shred", "log_days": -4}
    assert effective_policy(t) is None


def test_empty_policy_is_no_policy():
    t = Tenant(id="tenant-x", name="tenant-x")
    t.data_retention = {"store_bodies": "redacted"}
    assert effective_policy(t) is None  # store_bodies alone is the proxy's business


def test_disclosure_names_the_windows():
    t = Tenant(id="tenant-x", name="tenant-x")
    t.data_retention = {"run_days": 90, "log_days": 180, "body_days": 30}
    text = " ".join(retention_disclosure(None, t))
    assert "90 days" in text and "180 days" in text and "30 days" in text


# --- runs helper -----------------------------------------------------------

def test_runs_collapse_contiguous_sequences():
    runs = _runs_from_seqs([(5, "h5"), (3, "h3"), (4, "h4"), (9, "h9")])
    assert runs == [
        {"from": 3, "to": 5, "tail_hash": "h5"},
        {"from": 9, "to": 9, "tail_hash": "h9"},
    ]


# --- sweeper ---------------------------------------------------------------

def test_body_pass_removes_content_and_keeps_the_record(h):
    def seed(s):
        s.add(_log(TENANT, age_days=40, chain="c1", seq=1, pii_placeholder_kids=["kr-0123456789ab"]))
        s.add(_log(TENANT, age_days=1, chain="c1", seq=2, pii_placeholder_kids=["kr-0123456789ab"]))
        s.add(_log("t2", age_days=40, chain="c1", seq=3))
    h.seed(seed)
    db = h.Factory()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        assert scrub_bodies(db, TENANT, cutoff) == 1
        db.commit()
        old = db.query(ProxyLog).filter(ProxyLog.chain_seq == 1).one()
        assert old.request_body_preview is None and old.response_body_preview is None
        assert old.request_headers is None
        assert old.bodies_pruned_at is not None
        # The placeholders went with the bodies, so the row no longer cites
        # their key version: the version can be retired.
        assert old.pii_placeholder_kids is None
        assert old.row_hash == "h1"  # record layer untouched
        fresh = db.query(ProxyLog).filter(ProxyLog.chain_seq == 2).one()
        assert fresh.request_body_preview == "hello"
        assert fresh.pii_placeholder_kids == ["kr-0123456789ab"]
        other = db.query(ProxyLog).filter(ProxyLog.chain_seq == 3).one()
        assert other.request_body_preview == "hello"  # other tenant untouched
        # Idempotent: a second pass finds nothing.
        assert scrub_bodies(db, TENANT, cutoff) == 0
    finally:
        db.close()


def test_row_pass_declares_every_deleted_sequence(h):
    def seed(s):
        for seq in (10, 11, 12, 14):
            s.add(_log(TENANT, age_days=100, chain="c1", seq=seq))
        s.add(_log("t2", age_days=100, chain="c1", seq=13))   # interleaved tenant
        s.add(_log(TENANT, age_days=100, chain="c2", seq=1))
        s.add(_log(TENANT, age_days=1, chain="c1", seq=15))
        s.add(_log(TENANT, age_days=100, chain=None, seq=None))  # pre-a143 row
    h.seed(seed)
    db = h.Factory()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        # The prune deletes only rows the daily cost roll-up has read.
        from app.services import cost_rollup

        cost_rollup.close_due_days(db, TENANT, until=cost_rollup.day_of(cutoff), written=lambda now: now)
        deleted, records, cases = prune_log_rows(db, TENANT, cutoff)
        db.commit()
        assert deleted == 6          # 4 on c1 + 1 on c2 + 1 unchained
        assert records == 2          # one declaration per chain touched
        assert cases == 0
        c1 = db.query(AuditChainPrune).filter(AuditChainPrune.chain_id == "c1").one()
        assert c1.reason == REASON_RETENTION
        assert c1.tenant_id == TENANT
        assert c1.row_count == 4
        assert c1.runs == [
            {"from": 10, "to": 12, "tail_hash": "h12"},
            {"from": 14, "to": 14, "tail_hash": "h14"},
        ]
        assert (c1.seq_min, c1.seq_max) == (10, 14)
        # t2's row 13 and the fresh row 15 survive.
        left = {r.chain_seq for r in db.query(ProxyLog).filter(ProxyLog.chain_id == "c1")}
        assert left == {13, 15}
    finally:
        db.close()


def test_run_pass_takes_feedback_with_it(h):
    now = datetime.now(timezone.utc)

    def seed(s):
        for i, age in enumerate((100, 100, 1)):
            s.add(AISystemRun(
                id=f"run-{i}", tenant_id=TENANT, root_task_id=f"root-{i}",
                ai_system_id="group-default-t1", started_at=now - timedelta(days=age),
                terminal_state="completed", finalized_by="explicit", ))
            s.add(AISystemRunFeedback(
                id=f"fb-{i}", tenant_id=TENANT, root_task_id=f"root-{i}",
                user_id="u1", score=1,
            ))
    h.seed(seed)
    db = h.Factory()
    try:
        runs, fb, cases = prune_run_rows(db, TENANT, now - timedelta(days=30))
        db.commit()
        assert (runs, fb, cases) == (2, 2, 0)
        assert db.query(AISystemRun).count() == 1
        assert db.query(AISystemRunFeedback).count() == 1
    finally:
        db.close()


def test_sweep_tenant_runs_every_pass_and_reports(h):
    def seed(s):
        s.add(_log(TENANT, age_days=45, chain="c1", seq=1))   # bodies only
        s.add(_log(TENANT, age_days=400, chain="c1", seq=2))  # whole row
        t = s.query(Tenant).filter(Tenant.id == TENANT).one()
        t.data_retention = {"store_bodies": "full", "body_days": 30, "log_days": 365}
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == TENANT).one()
        result = sweep_tenant(db, tenant, effective_policy(tenant))
        assert result.errors == []
        assert result.bodies_scrubbed == 2   # both rows are past the body window
        assert result.logs_deleted == 1
        assert result.prune_records == 1
        assert db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).count() == 1
    finally:
        db.close()


# --- CP-13: a pass must drain, not tick ------------------------------------

def test_sweep_drains_a_backlog_within_one_tick(h):
    """A pass that ran once per tick capped drainage at BATCH_SIZE rows per
    tenant per hour. With batch=2 and 7 doomed rows, one tick must clear
    all seven, not two."""
    def seed(s):
        for seq in range(1, 8):
            s.add(_log(TENANT, age_days=400, chain="c1", seq=seq))
        t = s.query(Tenant).filter(Tenant.id == TENANT).one()
        t.data_retention = {"store_bodies": "full", "body_days": 30, "log_days": 365}
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == TENANT).one()
        result = sweep_tenant(db, tenant, effective_policy(tenant), batch=2)
        assert result.logs_deleted == 7
        assert result.unconverged == []
        assert db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).count() == 0
    finally:
        db.close()


def test_pass_that_spends_its_budget_is_reported_unconverged(h, monkeypatch):
    """When the budget runs out with rows still older than the cutoff, the
    declared window is not being honoured — say so rather than reporting a
    healthy-looking row count."""
    from app.services.data_retention import sweeper as sweeper_mod

    monkeypatch.setattr(sweeper_mod, "MAX_BATCHES_PER_PASS", 2)

    def seed(s):
        for seq in range(1, 8):
            s.add(_log(TENANT, age_days=400, chain="c1", seq=seq))
        t = s.query(Tenant).filter(Tenant.id == TENANT).one()
        t.data_retention = {"store_bodies": "full", "body_days": 30, "log_days": 365}
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == TENANT).one()
        result = sweep_tenant(db, tenant, effective_policy(tenant), batch=2)
        assert result.logs_deleted == 4          # 2 batches of 2, then stop
        assert "logs" in result.unconverged
        assert db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).count() == 3
    finally:
        db.close()


def test_drain_commits_each_batch(h):
    """A budget cut-off must leave the work already done durable, so the
    next tick resumes rather than repeats."""
    from app.services.data_retention.sweeper import _drain

    calls = {"steps": 0, "commits": 0}

    def step():
        calls["steps"] += 1
        return (2, 1) if calls["steps"] < 3 else (1, 0)

    def commit():
        calls["commits"] += 1

    totals, converged = _drain(step, batch=2, commit=commit)
    assert totals == [5, 2]
    assert converged is True
    assert calls["commits"] == 3


# --- CP-16: batch content is under body_days too ---------------------------

def _batch(session, tenant, *, age_days, n=1):
    """One batch job with `n` request rows carrying content."""
    now = datetime.now(timezone.utc)
    job = BatchJob(
        id=f"btj-{uuid.uuid4().hex[:12]}", tenant_id=tenant,
        provider="openai", model="gpt-5", endpoint="/v1/chat/completions",
        completion_window="24h", status="completed",
        created_at=now - timedelta(days=age_days),
    )
    session.add(job)
    for i in range(n):
        session.add(BatchRequest(
            id=f"btr-{uuid.uuid4().hex[:12]}", tenant_id=tenant,
            batch_job_id=job.id, custom_id=f"c{i}", status="succeeded",
            request_body={"messages": [{"role": "user", "content": "secret"}]},
            response_body={"choices": [{"message": {"content": "answer"}}]},
            created_at=now - timedelta(days=age_days),
        ))
    return job


def test_batch_bodies_are_scrubbed_by_the_body_window(h):
    """The data-handling page (https://docs.brutor.ai/governance/data-handling/) tells a DPO that `body_days` governs stored
    content. `batch_requests` holds the same class of content on another
    table and used to be reached by no retention pass at all."""
    def seed(s):
        _batch(s, TENANT, age_days=40, n=2)
        _batch(s, TENANT, age_days=1)
        _batch(s, "t2", age_days=40)
    h.seed(seed)
    db = h.Factory()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        assert scrub_batch_bodies(db, TENANT, cutoff) == 2
        db.commit()
        scrubbed = db.query(BatchRequest).filter(
            BatchRequest.tenant_id == TENANT,
            BatchRequest.request_body.is_(None),
        ).count()
        assert scrubbed == 2
        # Fresh rows and the other tenant keep their content.
        assert db.query(BatchRequest).filter(
            BatchRequest.request_body.isnot(None)
        ).count() == 2
        # Idempotent.
        assert scrub_batch_bodies(db, TENANT, cutoff) == 0
    finally:
        db.close()


def test_sweep_tenant_covers_batch_bodies(h):
    def seed(s):
        _batch(s, TENANT, age_days=40)
        t = s.query(Tenant).filter(Tenant.id == TENANT).one()
        t.data_retention = {"store_bodies": "full", "body_days": 30, "log_days": 365}
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == TENANT).one()
        result = sweep_tenant(db, tenant, effective_policy(tenant))
        assert result.errors == []
        assert result.batch_bodies_scrubbed == 1
        row = db.query(BatchRequest).one()
        assert row.request_body is None and row.response_body is None
        # The record layer survives — this is a content pass, not a delete.
        assert row.custom_id == "c0" and row.status == "succeeded"
    finally:
        db.close()


# --- run history follows proxy_logs -----------------------------------------

def _event(seq, *, age_days, log_id):
    at = datetime.now(timezone.utc) - timedelta(days=age_days)
    return RunEventFact(
        tenant_id=TENANT, root_task_id="root-h", seq=seq, proxy_log_id=log_id,
        decided_at=at, durability="async", ai_system_id="sys", action="mcp:crm/get",
        decision="allowed", phase="response", provenance="gateway_observed",
        occurred_at=at, facts_state="none",
    )


def _decision(seq, *, age_days, log_id):
    return RunPolicyDecision(
        tenant_id=TENANT, root_task_id="root-h", seq=seq, proxy_log_id=log_id,
        ai_system_id="sys", policy_id="kyc-first", policy_version=1, kind="requires",
        verdict="pass", mode="audit", relied_on_seqs=[],
        decided_at=datetime.now(timezone.utc) - timedelta(days=age_days),
    )


def test_run_history_pass_deletes_events_and_decisions_on_the_log_window(h):
    def seed(s):
        for seq, age in ((1, 400), (2, 400), (3, 1)):
            s.add(_event(seq, age_days=age, log_id=f"plog-{seq}"))
            s.add(_decision(seq, age_days=age, log_id=f"plog-{seq}"))
        # Another tenant's history is never touched.
        other = _event(1, age_days=400, log_id="plog-x")
        other.tenant_id = "t-other"
        s.add(other)
    h.seed(seed)
    db = h.Factory()
    try:
        events, decisions = prune_run_history_rows(
            db, TENANT, datetime.now(timezone.utc) - timedelta(days=365)
        )
        db.commit()
        assert (events, decisions) == (2, 2)
        assert [e.seq for e in db.query(RunEventFact).filter_by(tenant_id=TENANT)] == [3]
        assert [d.seq for d in db.query(RunPolicyDecision).all()] == [3]
        assert db.query(RunEventFact).filter_by(tenant_id="t-other").count() == 1
    finally:
        db.close()


def test_sweep_tenant_takes_the_run_history_with_the_rows(h):
    def seed(s):
        s.add(_log(TENANT, age_days=400, chain="c9", seq=1))
        s.add(_event(1, age_days=400, log_id="plog-old"))
        s.add(_decision(1, age_days=400, log_id="plog-old"))
        s.add(_event(2, age_days=1, log_id="plog-new"))
        t = s.query(Tenant).filter(Tenant.id == TENANT).one()
        t.data_retention = {"store_bodies": "full", "log_days": 365}
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == TENANT).one()
        result = sweep_tenant(db, tenant, effective_policy(tenant))
        assert result.errors == []
        assert result.logs_deleted == 1
        assert (result.run_events_deleted, result.run_decisions_deleted) == (1, 1)
        assert [e.seq for e in db.query(RunEventFact).all()] == [2]
    finally:
        db.close()


# --- the other stores of request content ------------------------------------

def test_the_body_window_reaches_decided_approval_arguments_and_finished_video_prompts(h):
    from app.database.models.tool_approval_request import ToolApprovalRequest
    from app.database.models.video_generation_job import VideoGenerationJob

    old = datetime.now(timezone.utc) - timedelta(days=60)

    def seed(s):
        for rid, status in (("tar-old", "approved"), ("tar-pending", "pending")):
            s.add(ToolApprovalRequest(
                id=rid, tenant_id=TENANT, server_config_id="sc-1", server_name="s",
                capability_type="tool", capability_name="send_email", requester_type="portal_user",
                requester_user_id="u1", requester_group_id="rg-1", requester_display="Alice",
                call_arguments={"body": "my diagnosis"}, request_metadata={"ip": "10.0.0.9"},
                status=status, token_used="N", originating_delegation_depth=0,
                timeout_seconds=300, expires_at=old, created_at=old,
            ))
        s.add(VideoGenerationJob(id="vgj-old", tenant_id=TENANT, actor_id="u1", prompt="my house",
                                 status="succeeded", created_at=old))
        s.add(VideoGenerationJob(id="vgj-pending", tenant_id=TENANT, actor_id="u1", prompt="next",
                                 status="pending", created_at=old))
    h.seed(seed)
    db = h.Factory()
    try:
        tenant = db.get(Tenant, TENANT)
        result = sweep_tenant(db, tenant, DataRetentionPolicy(body_days=30))
        assert (result.approval_arguments_scrubbed, result.video_prompts_scrubbed) == (1, 1)
        done = db.get(ToolApprovalRequest, "tar-old")
        assert done.call_arguments is None and done.request_metadata is None and done.requester_display is None
        assert done.status == "approved"
        # The reviewer of a pending request has not read its arguments yet,
        # and a pending prompt is what the core submits next.
        assert db.get(ToolApprovalRequest, "tar-pending").call_arguments is not None
        assert db.get(VideoGenerationJob, "vgj-old").prompt == ""
        assert db.get(VideoGenerationJob, "vgj-pending").prompt == "next"
        again = sweep_tenant(db, tenant, DataRetentionPolicy(body_days=30))
        assert (again.approval_arguments_scrubbed, again.video_prompts_scrubbed) == (0, 0)
    finally:
        db.close()


def test_the_log_window_deletes_old_a2a_tasks(h):
    from app.database.models.a2a_task import A2aTask

    now = datetime.now(timezone.utc)

    def seed(s):
        for tid, age in (("task-old", 400), ("task-new", 1)):
            s.add(A2aTask(id=tid, tenant_id=TENANT, state="completed",
                          status_timestamp=now - timedelta(days=age), task_json={"history": ["hi"]}))
    h.seed(seed)
    db = h.Factory()
    try:
        result = sweep_tenant(db, db.get(Tenant, TENANT), DataRetentionPolicy(log_days=365))
        assert result.a2a_tasks_deleted == 1
        assert [t.id for t in db.query(A2aTask)] == ["task-new"]
    finally:
        db.close()
