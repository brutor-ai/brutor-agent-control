# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Judged evidence is sealed, or it says so

A judged verdict (`ai.brutor.assessment`), the rubric it was judged against
(`ai.brutor.rubric`) and a human grade (`ai.brutor.adjudication`) are each
sealed by the core. When a seal fails:

* **in the call**, a transient failure (core unreachable, a core error) is
  retried at once, twice, with a short pause; a refusal (`invalid_record`)
  or an unavailable programme (`evidence_disabled`) is not. A tenant whose
  retries just failed gets one attempt per call for a short while (the
  breaker), so a down core does not stall the judge loop;
* **durably**, the row keeps its retry state (`seal_state`, attempts, next
  attempt, last error) and the compliance scheduler's retry pass seals the
  rows that are due, with exponential backoff and a cap, until the attempts
  are used up (`exhausted`, re-armed when a seal for the tenant succeeds).
  A late seal is marked `backfilled`, carries the same `action_id`, and is
  never sealed twice: a record the core already holds is adopted;
* **the Inbox** says so: one `capture_gap` item per tenant and check,
  raised on the failure, again at the escalation threshold and when the
  retries give up, and cleared when nothing of the check is left unsealed.

`BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY` decides what an unsealed verdict is
worth: `best_effort` (it counts, unsealed) or `fail_closed` (it does not
count until it is sealed: no review sample, no breach, no agreement, and a
grade whose adjudication cannot be sealed is not accepted, 503).
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import uuid
from datetime import date, datetime, timedelta, timezone

import pytest
from ulid import ULID

from app import env_vars
from app.api.v1.endpoints.admin.assurance_check_reviews import create_assurance_check_reviews_router
from app.api.v1.endpoints.admin.assurance_checks import create_assurance_checks_router
from app.core.logging_system import BrutorLogger
from app.database.models.action_record import ActionRecord
from app.database.models.ai_system_run import AISystemRun
from app.database.models.assurance_check import AssuranceCheck, AssuranceCheckResult, compute_spec_hash
from app.database.models.assurance_check_calibration import AssuranceCheckReview, AssuranceCheckRubric
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.evidence_log import EvidenceLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services.compliance import judged, judged_seal, sealing
from app.services.evidence import core_client
from tests import compliance_evidence_fakes as fakes
from tests.admin_endpoint_harness import build_admin_harness

FP = "e" * 64
POLICY = env_vars.BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY.name
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


def seed(session):
    for system in ("sys-s",):
        session.add(ResourceGroup(
            id=system, tenant_id="t1", name=system, description="", hierarchy_level=0,
            inherit_resources=True, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
        ))


@pytest.fixture(scope="module")
def harness():
    h = build_admin_harness([
        create_assurance_check_reviews_router(BrutorLogger("judged-seal-tests")),
        create_assurance_checks_router(BrutorLogger("judged-seal-tests")),
    ], extra_tenants=("t-off", "t-off2"))
    h.seed(seed)
    yield h
    h.close()


@pytest.fixture(autouse=True)
def core(monkeypatch):
    return fakes.install(monkeypatch)


@pytest.fixture
def db(harness):
    s = harness.Factory()
    yield s
    s.rollback()
    s.close()


@pytest.fixture(autouse=True)
def nothing_due(harness):
    """The module shares one database: every test starts with nothing of
    the earlier tests left to retry."""
    s = harness.Factory()
    for _kind, model in judged_seal.KINDS:
        s.query(model).filter(model.seal_state.in_(("pending", "exhausted"))).update(
            {model.seal_state: "sealed", model.seal_next_attempt_at: None}, synchronize_session=False
        )
    s.commit()
    s.close()


@pytest.fixture
def best_effort(monkeypatch):
    monkeypatch.setenv(POLICY, "best_effort")


@pytest.fixture
def fail_closed(monkeypatch):
    monkeypatch.setenv(POLICY, "fail_closed")


@pytest.fixture
def evidence_on(db):
    """The tenant's log exists: its evidence programme is on."""
    if db.get(EvidenceLog, "log-t1") is None:
        db.add(EvidenceLog(log_id="log-t1", tenant_id="t1", next_seq=1, tree_size=1, kid="k" * 64))
        db.commit()


def make_check(s, *, threshold=None, tenant="t1"):
    evaluator = {"rubric": "Is the notice clear?", "model_ref": "judge-model", "sample_rate": 1.0,
                 "template": "notice_clear"}
    spec = {"scope": {}, "tier": "semantic", "evaluator": evaluator, "output": "boolean",
            "trigger": "batch", "threshold": threshold}
    row = AssuranceCheck(
        id=f"chk-{ULID()}", tenant_id=tenant, name=f"check-{uuid.uuid4().hex[:6]}", version=1,
        spec_hash=compute_spec_hash(spec), scope={}, tier="semantic", evaluator=evaluator, output="boolean",
        trigger="batch", threshold=threshold, route_to_inbox=True, enabled=True,
    )
    s.add(row)
    s.flush()
    return row


def make_run(s, *, tenant="t1"):
    run = AISystemRun(
        id=f"run-{ULID()}", tenant_id=tenant, root_task_id=f"task-{uuid.uuid4().hex[:8]}", ai_system_id="sys-s",
        started_at=NOW - timedelta(minutes=10), ended_at=NOW - timedelta(minutes=5),
        terminal_state="completed", finalized_by="explicit", total_cost_usd=0,
    )
    s.add(run)
    s.flush()
    return run


def judge_one(s, check, *, value=True, at=NOW, run=None):
    """A judged verdict as the judge loop stores it, then sealed."""
    run = run or make_run(s, tenant=check.tenant_id)
    result = AssuranceCheckResult(
        id=f"ckr-{ULID()}", tenant_id=check.tenant_id, check_id=check.id, check_version=1, run_id=run.id,
        value={"value": value}, evidence={"run_id": run.id}, evaluator_fingerprint=FP, backtest=False,
        evaluated_at=at,
    )
    s.add(result)
    s.flush()
    outcome = judged.seal_assessment(
        s, check, result, root_task_id=run.root_task_id, ai_system_id=run.ai_system_id, now=at
    )
    return result, outcome


def inbox_item(s, check):
    return (
        s.query(AssuranceInboxItem)
        .filter(AssuranceInboxItem.fingerprint == judged_seal.inbox_fingerprint(check.id))
        .order_by(AssuranceInboxItem.first_seen_at.desc())
        .first()
    )


# ---------------------------------------------------------------------------
# The policy variable
# ---------------------------------------------------------------------------


class TestPolicyVariable:
    def test_registered_with_its_two_values_and_best_effort_by_default(self, monkeypatch):
        var = env_vars.BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY
        assert var in env_vars.VARIABLES
        assert var.default == "best_effort" and var.choices == ("best_effort", "fail_closed")
        monkeypatch.delenv(POLICY, raising=False)
        assert judged_seal.policy() == "best_effort" and not judged_seal.fail_closed()

    def test_fail_closed_in_any_case(self, monkeypatch):
        monkeypatch.setenv(POLICY, "FAIL_CLOSED")
        assert judged_seal.policy() == "fail_closed" and judged_seal.fail_closed()

    @pytest.mark.parametrize("raw", ["strict", "fail-closed", "off", "1"])
    def test_any_other_value_is_refused(self, raw):
        assert env_vars.BRUTOR_JUDGED_EVIDENCE_SEAL_POLICY.mismatch(raw) == "one of best_effort, fail_closed"


# ---------------------------------------------------------------------------
# Transient or not, and the backoff schedule
# ---------------------------------------------------------------------------


class TestRetryClass:
    @pytest.mark.parametrize("code", [core_client.ERROR_CORE_UNREACHABLE, core_client.ERROR_CORE])
    def test_transient_failures_are_retried_now_and_later(self, code):
        assert sealing.retry_class(code) == sealing.RETRY_NOW

    @pytest.mark.parametrize("code", [
        core_client.ERROR_EVIDENCE_DISABLED, core_client.ERROR_TENANT_KEY_UNAVAILABLE,
        judged_seal.ERROR_RUBRIC_UNSEALED, "internal", "something_new",
    ])
    def test_an_unavailable_programme_waits_for_the_retry_pass(self, code):
        assert sealing.retry_class(code) == sealing.RETRY_LATER

    @pytest.mark.parametrize("code", [
        core_client.ERROR_INVALID_RECORD, core_client.ERROR_PAYLOADS_UNAVAILABLE, "not_judged",
    ])
    def test_a_refusal_is_never_retried(self, code):
        assert sealing.retry_class(code) == sealing.RETRY_NEVER


class TestBackoff:
    def test_doubles_from_the_base_up_to_the_cap_within_the_jitter(self):
        for attempts in range(1, judged_seal.MAX_ATTEMPTS + 1):
            nominal = min(judged_seal.BACKOFF_BASE * 2 ** (attempts - 1), judged_seal.BACKOFF_CAP)
            delay = judged_seal.backoff_delay(attempts, "ckr-x")
            assert nominal * (1 - judged_seal.BACKOFF_JITTER) <= delay <= nominal * (1 + judged_seal.BACKOFF_JITTER)
        assert judged_seal.BACKOFF_BASE == timedelta(minutes=15)
        assert judged_seal.BACKOFF_CAP == timedelta(hours=6)
        assert judged_seal.backoff_delay(40, "ckr-x") <= judged_seal.BACKOFF_CAP * (1 + judged_seal.BACKOFF_JITTER)

    def test_the_jitter_is_deterministic_per_row_and_spreads_rows(self):
        assert judged_seal.backoff_delay(3, "ckr-a") == judged_seal.backoff_delay(3, "ckr-a")
        spread = {judged_seal.backoff_delay(3, f"ckr-{i}") for i in range(20)}
        assert len(spread) > 10

    def test_the_whole_schedule_is_about_two_days(self):
        total = sum((judged_seal.backoff_delay(n, "ckr-y") for n in range(1, judged_seal.MAX_ATTEMPTS)),
                    timedelta())
        assert timedelta(hours=30) <= total <= timedelta(hours=60)
        assert 1 < judged_seal.ESCALATE_AFTER_ATTEMPTS < judged_seal.MAX_ATTEMPTS


# ---------------------------------------------------------------------------
# The in-call retry
# ---------------------------------------------------------------------------


def _record():
    return sealing.build_record(sealing.RECORD_ASSESSMENT, verdict="assessment", kind="fyi",
                                action_id=f"ai.brutor.assessment/ckr-{uuid.uuid4().hex[:8]}")


class TestInCallRetry:
    def test_a_transient_failure_is_retried_twice_with_growing_pauses(self, core):
        core.script = [fakes.MODE_UNREACHABLE, fakes.MODE_CORE_ERROR]
        (out,) = sealing.seal_many_retrying("t1", [_record()])
        assert out.sealed and out.attempts == 3
        assert len(core.seal_calls) == 3 and core.sleeps == list(sealing.IN_CALL_DELAYS)
        assert sealing.IN_CALL_DELAYS[0] < sealing.IN_CALL_DELAYS[1] <= 2.0

    def test_three_transient_failures_give_up_with_the_last_error(self, core):
        core.mode = fakes.MODE_UNREACHABLE
        (out,) = sealing.seal_many_retrying("t1", [_record()])
        assert not out.sealed and out.error == core_client.ERROR_CORE_UNREACHABLE and out.attempts == 3

    @pytest.mark.parametrize("mode", [fakes.MODE_INVALID, fakes.MODE_DISABLED])
    def test_a_refusal_or_a_disabled_programme_is_one_attempt(self, core, mode):
        core.mode = mode
        (out,) = sealing.seal_many_retrying("t1", [_record()])
        assert not out.sealed and out.error == mode and out.attempts == 1
        assert len(core.seal_calls) == 1 and core.sleeps == []

    def test_a_record_the_core_already_holds_is_adopted_not_sealed_again(self, core):
        first, second = _record(), _record()
        core.script = [fakes.MODE_UNREACHABLE]

        def reconcile(records):
            # The first call's response was lost but it sealed `first`.
            return {first["action_id"]: "aa" * 32}

        outs = sealing.seal_many_retrying("t1", [first, second], reconcile=reconcile)
        assert [o.record_id for o in outs][0] == "aa" * 32 and outs[1].sealed
        assert [r["action_id"] for r in core.seal_calls[1]["records"]] == [second["action_id"]]

    def test_the_breaker_makes_the_next_calls_single_attempts_for_a_while(self, core, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(sealing, "_monotonic", lambda: clock[0])
        core.mode = fakes.MODE_UNREACHABLE
        sealing.seal_many_retrying("t1", [_record()])
        assert len(core.seal_calls) == 3
        (out,) = sealing.seal_many_retrying("t1", [_record()])
        assert len(core.seal_calls) == 4 and out.attempts == 1
        # Another tenant is not affected.
        sealing.seal_many_retrying("t2", [_record()])
        assert len(core.seal_calls) == 7
        clock[0] += sealing.BREAKER_SECONDS + 1
        sealing.seal_many_retrying("t1", [_record()])
        assert len(core.seal_calls) == 10
        # A success closes it at once.
        core.mode = fakes.MODE_OK
        sealing.seal_many_retrying("t1", [_record()])
        core.mode = fakes.MODE_UNREACHABLE
        sealing.seal_many_retrying("t1", [_record()])
        assert len(core.seal_calls) == 14


# ---------------------------------------------------------------------------
# A judged verdict that does not seal
# ---------------------------------------------------------------------------


class TestUnsealedVerdict:
    def test_best_effort_keeps_it_counted_schedules_a_retry_and_raises_a_warning(
        self, db, core, best_effort, evidence_on
    ):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        result, out = judge_one(db, check)
        assert not out.sealed and len(core.records("ai.brutor.assessment")) == 3
        assert result.seal_state == "pending" and result.seal_attempts == 1
        assert result.seal_error == "core_unreachable" and result.seal_detail
        due = judged_seal.backoff_delay(1, result.id)
        assert judged_seal.aware(result.seal_next_attempt_at) == NOW + due
        view = judged_seal.seal_view(result)
        assert view["state"] == "pending" and view["counted"] is True
        item = inbox_item(db, check)
        assert item.category == "capture_gap" and item.severity == "warning" and item.state == "open"
        assert item.evidence["check_id"] == check.id and item.evidence["policy"] == "best_effort"
        assert item.evidence["unsealed"]["assessment"] == {"pending": 1}
        assert item.evidence["last_error"] == "core_unreachable"

    def test_fail_closed_does_not_count_it_and_raises_a_critical_item(self, db, core, fail_closed, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        result, _ = judge_one(db, check)
        assert result.seal_state == "pending"
        assert judged_seal.seal_view(result)["counted"] is False
        assert inbox_item(db, check).severity == "critical"
        assert "withheld" in inbox_item(db, check).title

    def test_a_refusal_is_final_and_raised(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_INVALID
        check = make_check(db)
        result, _ = judge_one(db, check)
        assert len(core.seal_calls) == 1
        assert result.seal_state == "refused" and result.seal_next_attempt_at is None
        assert inbox_item(db, check).evidence["unsealed"]["assessment"] == {"refused": 1}
        db.commit()
        core.reset()
        judged.retry_due_seals(db, now=NOW + timedelta(days=30))
        assert core.seal_calls == []

    def test_a_sealed_verdict_has_no_retry_state_and_raises_nothing(self, db, core, best_effort):
        check = make_check(db)
        result, out = judge_one(db, check)
        assert out.sealed and result.seal_state == "sealed" and result.seal_next_attempt_at is None
        assert result.seal_error is None and result.evidence["assessment_record_id"] == out.record_id
        assert inbox_item(db, check) is None

    def test_best_effort_with_the_programme_off_raises_nothing(self, db, core, best_effort):
        """No tenant log was ever created (the core has no key): a disabled
        programme is shown as disabled, not as a gap on every verdict."""
        core.mode = fakes.MODE_DISABLED
        check = make_check(db, tenant="t-off")
        result, _ = judge_one(db, check)
        assert result.seal_state == "pending" and inbox_item(db, check) is None

    def test_fail_closed_with_the_programme_off_is_raised(self, db, core, fail_closed):
        core.mode = fakes.MODE_DISABLED
        check = make_check(db, tenant="t-off2")
        judge_one(db, check)
        assert inbox_item(db, check).severity == "critical"

    def test_the_item_is_one_per_check_and_tenant(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        a, b = make_check(db), make_check(db)
        judge_one(db, a)
        judge_one(db, a)
        judge_one(db, b)
        items = db.query(AssuranceInboxItem).filter(
            AssuranceInboxItem.fingerprint.in_([judged_seal.inbox_fingerprint(a.id),
                                                judged_seal.inbox_fingerprint(b.id)])).all()
        assert len(items) == 2
        assert inbox_item(db, a).occurrence_count == 2
        assert inbox_item(db, a).evidence["unsealed"]["assessment"] == {"pending": 2}


# ---------------------------------------------------------------------------
# The durable retry
# ---------------------------------------------------------------------------


class TestRetryPass:
    def test_only_due_rows_are_sealed(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        early, _ = judge_one(db, check, at=NOW - timedelta(hours=2))
        late, _ = judge_one(db, check, at=NOW)
        sealed_already, _ = judge_one(db, check, at=NOW)
        sealed_already.seal_state, sealed_already.seal_next_attempt_at = "sealed", None
        db.commit()
        core.reset()
        stats = judged.retry_due_seals(db, now=NOW + timedelta(minutes=1))
        sent = [r["action_id"] for r in core.records("ai.brutor.assessment")]
        assert sent == [f"ai.brutor.assessment/{early.id}"]
        assert stats["assessments_sealed"] == 1
        db.refresh(early), db.refresh(late)
        assert early.seal_state == "sealed" and early.evidence["assessment_record_id"]
        assert late.seal_state == "pending"

    def test_a_late_seal_is_marked_backfilled_with_the_same_action_id(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        result, _ = judge_one(db, check)
        first = core.records("ai.brutor.assessment")[0]
        assert "backfilled" not in first["context"]
        db.commit()
        core.reset()
        judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
        (late,) = core.records("ai.brutor.assessment")
        assert late["context"]["backfilled"] is True and late["action_id"] == first["action_id"]
        assert late["controls"] == first["controls"] and late["payload"] == first["payload"]

    def test_a_record_the_core_already_holds_is_adopted(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        result, _ = judge_one(db, check)
        # The core sealed it, but the answer never arrived.
        db.add(ActionRecord(
            record_id="ef" * 32, tenant_id="t1", log_id="log-t1", seq=int(uuid.uuid4().int % 10**9),
            ai_system_id="sys-s", verdict="assessment", kind="fyi", surface="control_plane",
            timestamp=NOW + timedelta(seconds=1), statement=b"s", kid="k" * 64,
            record={"action_id": f"ai.brutor.assessment/{result.id}"},
        ))
        db.commit()
        core.reset()
        judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
        assert core.seal_calls == []
        db.refresh(result)
        assert result.seal_state == "sealed" and result.evidence["assessment_record_id"] == "ef" * 32

    def test_failures_back_off_escalate_then_exhaust(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        result, _ = judge_one(db, check)
        db.commit()
        seen = []
        now = NOW
        while result.seal_state == "pending":
            now = judged_seal.aware(result.seal_next_attempt_at)
            judged.retry_due_seals(db, now=now)
            db.refresh(result)
            seen.append((result.seal_attempts, inbox_item(db, check).occurrence_count))
            expected_next = (now + judged_seal.backoff_delay(result.seal_attempts, result.id)
                             if result.seal_state == "pending" else None)
            assert judged_seal.aware(result.seal_next_attempt_at) == expected_next
        assert result.seal_attempts == judged_seal.MAX_ATTEMPTS and result.seal_state == "exhausted"
        # Raised on the first failure, again at the threshold and when the
        # retries give up; never on the attempts between.
        counts = dict(seen)
        assert counts[judged_seal.ESCALATE_AFTER_ATTEMPTS - 1] == 1
        assert counts[judged_seal.ESCALATE_AFTER_ATTEMPTS] == 2
        assert counts[judged_seal.MAX_ATTEMPTS - 1] == 2
        assert counts[judged_seal.MAX_ATTEMPTS] == 3
        item = inbox_item(db, check)
        assert item.evidence["unsealed"]["assessment"] == {"exhausted": 1}
        assert "gave up" in item.title
        core.reset()
        judged.retry_due_seals(db, now=now + timedelta(days=10))
        assert core.seal_calls == []

    def test_a_success_for_the_tenant_rearms_exhausted_rows(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        stuck, _ = judge_one(db, check)
        stuck.seal_state, stuck.seal_attempts, stuck.seal_next_attempt_at = "exhausted", judged_seal.MAX_ATTEMPTS, None
        db.commit()
        core.mode = fakes.MODE_OK
        fresh, out = judge_one(db, check, at=NOW + timedelta(days=3))
        assert out.sealed
        db.refresh(stuck)
        assert stuck.seal_state == "pending"
        assert judged_seal.aware(stuck.seal_next_attempt_at) == NOW + timedelta(days=3)
        db.commit()
        judged.retry_due_seals(db, now=NOW + timedelta(days=3, minutes=1))
        db.refresh(stuck)
        assert stuck.seal_state == "sealed"

    def test_the_item_clears_when_nothing_of_the_check_is_left_unsealed(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        a, _ = judge_one(db, check, at=NOW - timedelta(hours=3))
        b, _ = judge_one(db, check, at=NOW)
        db.commit()
        core.mode = fakes.MODE_OK
        judged.retry_due_seals(db, now=NOW - timedelta(hours=3) + timedelta(hours=1))
        item = inbox_item(db, check)
        assert item.state == "open"  # b is not yet due, so not yet sealed
        judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
        db.refresh(item)
        assert item.state == "resolved" and item.disposition == "fixed"
        assert item.resolved_by == "system" and "sealed" in item.resolution_note

    def test_fail_closed_seals_the_rubric_before_its_verdicts(self, db, core, fail_closed, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        rubric = judged.freeze_rubric(db, check, today=NOW.date(), now=NOW).rubric
        assert rubric.seal_state == "pending"
        core.reset()
        result, _ = judge_one(db, check)
        # Under fail_closed a verdict is not sealed against an unsealed rubric.
        assert core.seal_calls == []
        assert result.seal_state == "pending" and result.seal_error == judged_seal.ERROR_RUBRIC_UNSEALED
        db.commit()
        judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
        db.refresh(rubric), db.refresh(result)
        assert rubric.seal_state == "sealed" and rubric.record_id
        assert result.seal_state == "sealed"
        types = [r["record_type"] for c in core.seal_calls for r in c["records"]]
        assert types == ["ai.brutor.rubric", "ai.brutor.assessment"]

    def test_freezing_leaves_an_unsealed_rubric_to_the_retry_pass(self, db, core, best_effort):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        first = judged.freeze_rubric(db, check, today=NOW.date(), now=NOW)
        assert first.rubric.record_id is None and first.rubric.seal_state == "pending"
        core.reset()
        again = judged.freeze_rubric(db, check, today=NOW.date(), now=NOW + timedelta(minutes=5))
        assert again.rubric.id == first.rubric.id and core.seal_calls == []
        db.commit()
        judged.retry_due_seals(db, now=NOW + timedelta(hours=1))
        db.refresh(first.rubric)
        assert first.rubric.record_id and first.rubric.seal_state == "sealed"
        (rec,) = core.records("ai.brutor.rubric")
        assert rec["context"]["backfilled"] is True

    def test_a_late_assessment_reaches_its_review(self, db, core, best_effort, evidence_on):
        core.mode = fakes.MODE_UNREACHABLE
        check = make_check(db)
        last_monday = judged.week_start(NOW.date()) - timedelta(days=7)
        at = datetime.combine(last_monday, datetime.min.time(), tzinfo=timezone.utc) + timedelta(hours=1)
        result, _ = judge_one(db, check, at=at)
        (review,) = judged.sample_week(db, check, last_monday)
        assert review.assessment_record_id is None
        db.commit()
        core.mode = fakes.MODE_OK
        judged.retry_due_seals(db, now=at + timedelta(hours=1))
        db.refresh(review), db.refresh(result)
        assert review.assessment_record_id == result.evidence["assessment_record_id"]


# ---------------------------------------------------------------------------
# What fail_closed withholds
# ---------------------------------------------------------------------------


class TestFailClosedWithholds:
    def test_the_review_sample_takes_only_sealed_verdicts(self, db, core, fail_closed, evidence_on):
        check = make_check(db)
        last_monday = judged.week_start(NOW.date()) - timedelta(days=7)
        at = datetime.combine(last_monday, datetime.min.time(), tzinfo=timezone.utc) + timedelta(hours=1)
        sealed_result, _ = judge_one(db, check, at=at)
        core.mode = fakes.MODE_UNREACHABLE
        judge_one(db, check, at=at + timedelta(hours=1))
        reviews = judged.sample_week(db, check, last_monday)
        assert [r.sample_key for r in reviews] == [sealed_result.run_id]

    def test_best_effort_samples_unsealed_verdicts_too(self, db, core, best_effort, evidence_on):
        check = make_check(db)
        last_monday = judged.week_start(NOW.date()) - timedelta(days=7)
        at = datetime.combine(last_monday, datetime.min.time(), tzinfo=timezone.utc) + timedelta(hours=1)
        judge_one(db, check, at=at)
        core.mode = fakes.MODE_UNREACHABLE
        judge_one(db, check, at=at + timedelta(hours=1))
        assert len(judged.sample_week(db, check, last_monday)) == 2

    def test_a_breach_waits_for_the_seal(self, db, core, monkeypatch, fail_closed, evidence_on):
        from app.services.assurance_checks.judge import JudgeExecutor

        check = make_check(db, threshold={"kind": "value", "op": "eq", "value": False, "severity": "warning"})
        judged.freeze_rubric(db, check)
        now = datetime.now(timezone.utc)
        db.add(AISystemRun(
            id=f"run-{ULID()}", tenant_id="t1", root_task_id=f"task-{uuid.uuid4().hex[:6]}", ai_system_id="sys-s",
            started_at=now - timedelta(minutes=10), ended_at=now - timedelta(minutes=5),
            terminal_state="completed", finalized_by="explicit", total_cost_usd=0,
        ))
        db.commit()
        core.mode = fakes.MODE_UNREACHABLE
        ex = JudgeExecutor(BrutorLogger("judge"))
        monkeypatch.setattr(ex, "run_transcript", lambda *a, **k: ("MODEL RESPONSE: x", {"hops": 1}))
        monkeypatch.setattr(ex, "judge_call", lambda *a, **k: ('{"value": false}', 10))
        stats = ex.run_check(db, check)
        assert stats["judged"] >= 1 and stats["pending_seal"] == stats["judged"] and stats["breaches"] == 0
        breach_fp = f"check_breach:{check.id}:v1"
        assert db.query(AssuranceInboxItem).filter(AssuranceInboxItem.fingerprint == breach_fp).count() == 0
        results = db.query(AssuranceCheckResult).filter(AssuranceCheckResult.check_id == check.id).all()
        assert all(r.evidence["breach_withheld"] is True for r in results)
        core.mode = fakes.MODE_OK
        judged.retry_due_seals(db, now=now + timedelta(hours=1))
        item = db.query(AssuranceInboxItem).filter(AssuranceInboxItem.fingerprint == breach_fp).one()
        assert item.category == "check_breach" and item.evidence["run_id"] in {r.run_id for r in results}
        assert item.occurrence_count == len(results)
        for r in results:
            db.refresh(r)
            assert "breach_withheld" not in r.evidence and r.seal_state == "sealed"

    def test_best_effort_raises_the_breach_at_once(self, db, core, monkeypatch, best_effort, evidence_on):
        from app.services.assurance_checks.judge import JudgeExecutor

        check = make_check(db, threshold={"kind": "value", "op": "eq", "value": False, "severity": "warning"})
        now = datetime.now(timezone.utc)
        db.add(AISystemRun(
            id=f"run-{ULID()}", tenant_id="t1", root_task_id=f"task-{uuid.uuid4().hex[:6]}", ai_system_id="sys-s",
            started_at=now - timedelta(minutes=10), ended_at=now - timedelta(minutes=5),
            terminal_state="completed", finalized_by="explicit", total_cost_usd=0,
        ))
        db.commit()
        core.mode = fakes.MODE_UNREACHABLE
        ex = JudgeExecutor(BrutorLogger("judge"))
        monkeypatch.setattr(ex, "run_transcript", lambda *a, **k: ("MODEL RESPONSE: x", {"hops": 1}))
        monkeypatch.setattr(ex, "judge_call", lambda *a, **k: ('{"value": false}', 10))
        stats = ex.run_check(db, check)
        assert stats["judged"] >= 1 and stats["breaches"] == stats["judged"] == stats["pending_seal"]

    def test_agreement_counts_only_sealed_grades(self, db, core, monkeypatch, evidence_on):
        check = make_check(db)
        monkeypatch.setenv(POLICY, "best_effort")
        rows = []
        for i in range(12):
            r = AssuranceCheckReview(
                id=f"rev-{ULID()}".lower(), tenant_id="t1", check_id=check.id, evaluator_fingerprint=FP,
                week=date(2026, 11, 9), sample_key=f"run-{i}-{uuid.uuid4().hex[:6]}", assessment_record_id="cd" * 32,
                judged_result="met", status="pending", blind=True,
            )
            db.add(r)
            rows.append(r)
        db.flush()
        for i, r in enumerate(rows):
            core.mode = fakes.MODE_OK if i < 10 else fakes.MODE_UNREACHABLE
            judged.grade_review(db, check, r, human_result="met", reviewer="x")
        assert judged.agreement_for(db, check, fingerprint=FP)["n"] == 12
        monkeypatch.setenv(POLICY, "fail_closed")
        assert judged.agreement_for(db, check, fingerprint=FP)["n"] == 10


# ---------------------------------------------------------------------------
# Grades
# ---------------------------------------------------------------------------


class TestGrades:
    def _review(self, db, check, *, assessment_record_id="cd" * 32, sample_key=None):
        r = AssuranceCheckReview(
            id=f"rev-{ULID()}".lower(), tenant_id=check.tenant_id, check_id=check.id, evaluator_fingerprint=FP,
            week=date(2026, 11, 9), sample_key=sample_key or f"run-{uuid.uuid4().hex[:8]}",
            assessment_record_id=assessment_record_id, judged_result="met", status="pending", blind=True,
        )
        db.add(r)
        db.commit()
        return r

    def _grade(self, harness, check, review, result="not_met"):
        return harness.client.post(f"/v1/admin/assurance-checks/{check.id}/reviews/{review.id}",
                                   json={"human_result": result}, headers=harness.headers())

    def test_fail_closed_refuses_a_grade_it_cannot_seal(self, harness, db, core, fail_closed, evidence_on):
        check = make_check(db)
        db.commit()
        review = self._review(db, check)
        core.mode = fakes.MODE_UNREACHABLE
        r = self._grade(harness, check, review)
        assert r.status_code == 503, r.text
        assert r.headers["Retry-After"] == str(judged_seal.GRADE_RETRY_AFTER_SECONDS)
        detail = r.json()["detail"]
        assert detail["code"] == "adjudication_not_sealed" and detail["seal_error"] == "core_unreachable"
        assert detail["retry_after_seconds"] == judged_seal.GRADE_RETRY_AFTER_SECONDS
        assert len(core.records("ai.brutor.adjudication")) == 3
        db.expire_all()
        stored = db.get(AssuranceCheckReview, review.id)
        assert stored.status == "pending" and stored.human_result is None and stored.seal_state is None
        assert inbox_item(db, check).severity == "critical"
        # The same grade, once the core answers, is accepted and sealed.
        core.mode = fakes.MODE_OK
        again = self._grade(harness, check, review)
        assert again.status_code == 200, again.text
        assert again.json()["seal"]["sealed"] and again.json()["review"]["adjudication_seal"]["state"] == "sealed"
        db.expire_all()
        assert inbox_item(db, check).state == "resolved"

    def test_fail_closed_refuses_a_grade_of_a_verdict_still_waiting_for_its_seal(
        self, harness, db, core, fail_closed, evidence_on
    ):
        check = make_check(db)
        core.mode = fakes.MODE_UNREACHABLE
        result, _ = judge_one(db, check)
        db.commit()
        review = self._review(db, check, assessment_record_id=None, sample_key=result.run_id)
        core.mode = fakes.MODE_OK
        core.reset()
        r = self._grade(harness, check, review)
        assert r.status_code == 503 and r.json()["detail"]["code"] == "assessment_not_sealed"
        assert "Retry-After" in r.headers and core.seal_calls == []

    def test_fail_closed_refuses_a_grade_of_a_verdict_that_will_never_be_sealed(
        self, harness, db, core, fail_closed, evidence_on
    ):
        check = make_check(db)
        core.mode = fakes.MODE_INVALID
        result, _ = judge_one(db, check)
        db.commit()
        review = self._review(db, check, assessment_record_id=None, sample_key=result.run_id)
        core.mode = fakes.MODE_OK
        r = self._grade(harness, check, review)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "assessment_not_sealed"

    def test_best_effort_keeps_the_grade_and_retries_its_adjudication(
        self, harness, db, core, best_effort, evidence_on
    ):
        check = make_check(db)
        db.commit()
        review = self._review(db, check)
        core.mode = fakes.MODE_UNREACHABLE
        r = self._grade(harness, check, review)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["review"]["status"] == "graded" and not body["seal"]["sealed"]
        assert body["review"]["adjudication_seal"]["state"] == "pending"
        assert body["review"]["adjudication_seal"]["counted"] is True
        assert inbox_item(db, check).severity == "warning"
        core.mode = fakes.MODE_OK
        db.expire_all()
        judged.retry_due_seals(db, now=datetime.now(timezone.utc) + timedelta(hours=1))
        stored = db.get(AssuranceCheckReview, review.id)
        assert stored.seal_state == "sealed" and stored.adjudication_record_id
        (late,) = core.records("ai.brutor.adjudication")[-1:]
        assert late["context"]["backfilled"] is True and late["disposition"]["authority"] == review.id

    def test_a_different_grade_is_a_different_action(self, db, core, best_effort):
        check = make_check(db)
        review = self._review(db, check)
        a = judged.adjudication_record(check, review, human_result="met", human_score=None)
        b = judged.adjudication_record(check, review, human_result="not_met", human_score=None)
        assert a["action_id"] != b["action_id"]
        assert a["action_id"].startswith(f"ai.brutor.adjudication/{review.id}/")


# ---------------------------------------------------------------------------
# The API says where each row stands
# ---------------------------------------------------------------------------


class TestApi:
    def test_results_carry_their_seal_state(self, harness, db, core, fail_closed, evidence_on):
        check = make_check(db)
        core.mode = fakes.MODE_UNREACHABLE
        result, _ = judge_one(db, check)
        db.commit()
        body = harness.client.get(f"/v1/admin/assurance-checks/{check.id}/results",
                                  headers=harness.headers()).json()
        (row,) = body["results"]
        assert row["seal"] == {
            "state": "pending", "counted": False, "attempts": 1,
            "next_attempt_at": judged_seal.aware(result.seal_next_attempt_at).isoformat(),
            "error": "core_unreachable", "detail": result.seal_detail,
        }


def test_the_scheduler_runs_the_retry_pass_every_tick(monkeypatch):
    from app.services.compliance import scheduler

    called = []
    monkeypatch.setattr(judged, "retry_due_seals", lambda db, now=None: called.append(now) or {"assessments_sealed": 0})
    monkeypatch.setattr(scheduler, "_last_run", {})
    monkeypatch.setattr(scheduler, "SessionLocal", lambda: _NullSession())
    from app.services.compliance import evidence_findings, incidents, reports

    monkeypatch.setattr(incidents, "scan_deadlines", lambda db, now=None: 0)
    monkeypatch.setattr(evidence_findings, "scan_unwitnessed", lambda db, now=None: 0)
    monkeypatch.setattr(evidence_findings, "scan_capture_gaps", lambda db, now=None: 0)
    monkeypatch.setattr(judged, "run_judged_cycle", lambda db, now=None: {})
    monkeypatch.setattr(reports, "run_scheduled", lambda db, today=None: 0)
    scheduler.run_once(NOW)
    scheduler.run_once(NOW + timedelta(minutes=15))
    assert called == [NOW, NOW + timedelta(minutes=15)]


class _NullSession:
    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass
