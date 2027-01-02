# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The assurance schedulers leave the AI Systems alone that a tenant's plan holds
back, and those below one; what waits for them is there when they come back.

Each scheduler is asked twice about the same three systems, one of them
paused and one below it: while the mark is there, and after it is gone.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_drift import AISystemDriftEvent
from app.database.models.ai_system_run import AISystemRun
from app.database.models.assurance_check import AssuranceCheck, AssuranceCheckResult
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.resource_group import ResourceGroup
from app.database.models.run_policy import RunPolicy
from app.database.models.tenant import Tenant
from app.services import gate_exception_reminders, production_presentability, run_history_inbox, run_policy_check_findings
from app.services.ai_system_response import assurance_scheduler
from app.services.ai_system_response.actuator import pending_drift_events
from app.services.assurance_checks import scheduler as checks
from app.services.assurance_checks.judge import JudgeExecutor
from app.services.tenant import plan_pause
from tests.test_identity_policy_routes import _exception, _group, harness_on

ALL, RUNNING = {"paused", "inside", "running"}, {"running"}


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    for harness in harness_on(request.param, "plan_pause_jobs"):
        _group(harness, "paused", ai_system=True, stage="active")
        _group(harness, "inside", parent="paused", ai_system=True, stage="active")
        _group(harness, "running", ai_system=True, stage="active")
        _pause(harness, True)
        yield harness


def _pause(h, value):
    h.seed(lambda s: setattr(s.get(ResourceGroup, "paused"), "paused_by_plan", value))


def _twice(h, ask):
    """What `ask(session)` says while the system is paused, and afterwards."""
    said = []
    for value in (True, None):
        _pause(h, value)
        s = h.Factory()
        try:
            said.append(ask(s))
        finally:
            s.rollback()
            s.close()
    return said


def test_a_held_group_is_the_marked_one_and_all_below_it(h):
    held = lambda s: {row[0] for row in s.query(ResourceGroup.id).filter(ResourceGroup.id.in_(plan_pause.held_groups()))}  # noqa: E731
    assert _twice(h, held) == [{"paused", "inside"}, set()]
    # A cycle in the tree ends, and a row of no group is nobody's to hold.
    h.seed(lambda s: setattr(s.get(ResourceGroup, "paused"), "parent_group_id", "inside"))
    assert _twice(h, held) == [{"paused", "inside"}, set()]
    assert _twice(h, lambda s: (plan_pause.all_held(s, ["paused", "inside"]), plan_pause.all_held(s, ["inside", "running"]),
                                plan_pause.all_held(s, []))) == [(True, False, False), (False, False, False)]


def test_nothing_answers_to_the_drift_of_a_paused_system(h):
    h.seed(lambda s: [s.add(AISystemDriftEvent(
        id=f"drift-{one}", tenant_id="t1", ai_system_id=one, drift_class="cost", metric_key="cost_per_run",
        severity="high", status="active", detected_at=datetime.now(timezone.utc))) for one in ALL])
    assert _twice(h, lambda s: {e.ai_system_id for e in pending_drift_events(s)}) == [RUNNING, ALL]


def test_no_health_is_judged_and_no_report_captured_of_a_paused_system(h, monkeypatch):
    """It is refused because of the plan, which is not `silent`."""
    from app.services import ai_system_assurance

    h.seed(lambda s: setattr(s.get(Tenant, "t1"), "assurance_capture_interval_hours", 24))
    judged = []
    monkeypatch.setattr(assurance_scheduler, "SessionLocal", h.Factory)
    monkeypatch.setattr(ai_system_assurance, "upsert_health", lambda db, system: judged.append(system.id) or SimpleNamespace(
        health_state="healthy", health_score=1, reasons=[]))
    monkeypatch.setattr(ai_system_assurance, "capture", lambda db, system, trigger: None)

    def tick(_session):
        judged.clear()
        assurance_scheduler.run_once()
        return set(judged)

    assert _twice(h, tick) == [RUNNING, ALL]


def test_no_model_judges_the_runs_of_a_paused_system(h):
    now = datetime.now(timezone.utc)

    def rows(s):
        s.get(Tenant, "t1").default_judge_model_id = None
        for one in ALL:
            s.add(AISystemRun(id=f"run-{one}", tenant_id="t1", root_task_id=f"task-{one}", ai_system_id=one,
                              started_at=now - timedelta(hours=1), ended_at=now - timedelta(minutes=30),
                              terminal_state="completed", finalized_by="explicit"))
        s.add(_check("chk-judged", "semantic", {"rubric": "Is it kind?", "model_ref": "judge", "sample_rate": 1.0}, None))

    h.seed(rows)

    class Judge(JudgeExecutor):
        def run_transcript(self, db, tenant_id, root_task_id):
            read.append(root_task_id.removeprefix("task-"))
            return "", None

    def judged(s):
        read.clear()
        Judge(BrutorLogger("test-judge")).run_check(s, s.get(AssuranceCheck, "chk-judged"))
        return set(read)

    read = []
    assert _twice(h, judged) == [RUNNING, ALL]


def _check(check_id, tier, evaluator, threshold, scope=None):
    return AssuranceCheck(
        id=check_id, tenant_id="t1", name=check_id, version=1, spec_hash=check_id, scope=scope or {}, tier=tier,
        evaluator=evaluator, output="boolean", trigger="batch", threshold=threshold, route_to_inbox=False, enabled=True,
        created_by="seed")


def test_no_window_is_judged_that_is_about_paused_systems_only(h):
    def rows(s):
        for name, systems in (("chk-paused", ["paused", "inside"]), ("chk-both", ["paused", "running"]), ("chk-all", None)):
            s.add(_check(name, "deterministic", {"expression": "true"}, {"kind": "rate_over", "value": 0.5},
                         {"ai_system_ids": systems} if systems else {}))
            s.flush()
            s.add(AssuranceCheckResult(
                id=f"res-{name}", tenant_id="t1", check_id=name, check_version=1, run_id=f"run-{name}",
                value={"value": True}, evaluator_fingerprint=name, backtest=False, evaluated_at=datetime.now(timezone.utc)))

    h.seed(rows)

    def windows(s):
        before = {r.id for r in s.query(AssuranceCheckResult).filter(AssuranceCheckResult.run_id.is_(None))}
        checks.evaluate_rate_windows(s, SimpleNamespace(raise_item=lambda *a, **k: None))
        return {r.check_id for r in s.query(AssuranceCheckResult).filter(AssuranceCheckResult.run_id.is_(None)) if r.id not in before}

    assert _twice(h, windows) == [{"chk-both", "chk-all"}, {"chk-paused", "chk-both", "chk-all"}]


def test_no_reminder_is_raised_about_a_paused_system(h):
    for one in ALL:
        _exception(h, one, xid=f"gex-{one}", days=-1)

    def raised(s):
        gate_exception_reminders.sweep(s)
        return {i.ai_system_id for i in s.query(AssuranceInboxItem)}

    assert _twice(h, raised) == [RUNNING, ALL]


def test_what_cannot_be_presented_is_not_looked_for_and_a_finding_stays(h, monkeypatch):
    seen = []
    monkeypatch.setattr(production_presentability, "check_system", lambda db, system, inbox, now: seen.append(system.id) or {
        "presentable": True, "cleared": 0})
    cleared = []
    monkeypatch.setattr(production_presentability, "_clear", lambda db, tenant, system, inbox, why: cleared.append(system) or 1)
    now = datetime.now(timezone.utc)
    h.seed(lambda s: s.add(AssuranceInboxItem(
        id="inb-paused", tenant_id="t1", ai_system_id="paused", category="identity", severity="critical", state="open",
        fingerprint=production_presentability.fingerprint("paused"), title="x", evidence={}, first_seen_at=now, last_seen_at=now)))

    def swept(s):
        seen.clear()
        production_presentability.sweep(s)
        return set(seen)

    assert _twice(h, swept) == [RUNNING, ALL]
    assert cleared == [], "a paused system is in service still"


def test_the_run_policies_of_a_paused_system_are_not_looked_at(h, monkeypatch):
    now = datetime.now(timezone.utc)

    def rows(s):
        for one in ALL:
            s.add(RunPolicy(tenant_id="t1", group_id=one, id="rule", kind="requires", definition={}, effect="deny",
                            mode="enforce", version=1, enabled=True))
            s.add(AISystemRun(id=f"run-{one}", tenant_id="t1", root_task_id=f"task-{one}", ai_system_id=one,
                              started_at=now - timedelta(hours=1), ended_at=now - timedelta(minutes=30),
                              terminal_state="completed", finalized_by="explicit", run_history_incomplete=True))

    h.seed(rows)
    assert _twice(h, lambda s: {system for _tenant, system in run_history_inbox._history_keeping(s)}) == [RUNNING, ALL]

    seen = []
    monkeypatch.setattr(run_policy_check_findings, "sweep_system", lambda db, system: seen.append(system.id) or {
        "raised": 0, "resolved": 0})

    def checked(s):
        seen.clear()
        run_policy_check_findings.sweep(s)
        return set(seen)

    assert _twice(h, checked) == [RUNNING, ALL]

    def levels(s):
        told = []
        run_history_inbox.sweep_history_levels(s, now, SimpleNamespace(
            raise_item=lambda db, **item: told.append(item["ai_system_id"])))
        return set(told)

    assert _twice(h, levels) == [RUNNING, ALL]
