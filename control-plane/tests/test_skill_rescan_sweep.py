# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Published skill versions are scanned again by themselves
(`app/services/agent_skill_rescan_sweep.py`, `agent_skill_admission/rescan.py`).

* A version is due when the newest evidence of a scanner its origin requires
  is older than `rescan_days` or of another scanner version, and only then;
  asking twice asks once; 0 is off.
* One scheduled scan per tenant, a few in the installation, every tenant in
  turn; a suspended tenant's wait; a person's scan takes a scheduled one's
  place.
* A bad result alerts, is audited and marks the version, once per evidence
  row. Only a policy that says so switches the version off, and the same
  evidence never does it twice.
* A scan that fails or is partial switches nothing off, takes no earlier
  result away, is tried again soon and alerts the third time.

On Postgres (the content hash, the queue's guards and the row locks are the
database's).
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.api.v1.endpoints.admin.agent_skills_distribution import create_agent_skills_distribution_router
from app.constants.agent_skill_admission import CISCO_SKILL_SCANNER, SKILLSPECTOR, ScanStatus, Severity
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from app.middleware.authorship import AuthorshipContextMiddleware
from app.services import agent_skill_rescan_sweep as sweep
from app.services.agent_skill_admission import rescan
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.skill_scan_core_double import CoreDouble, Outcome, findings
from tests.test_skill_distribution import (
    BASE,
    MANAGER,
    POLICY,
    PUBLISHER,
    pytestmark,  # noqa: F401 - the same Postgres gate
)

#: When the test that runs began (the fixture `h` reads the clock).
NOW = datetime.min.replace(tzinfo=timezone.utc)
DAY = timedelta(days=1)
HOUR = timedelta(hours=1)
BAD = findings(Severity.CRITICAL)
_n = {"i": 0}


@pytest.fixture(scope="module")
def module_h():
    for url in throwaway_pg_database("skills_rescan"):
        log = BrutorLogger("test-skill-rescan")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_agent_skills_admission_router(logger=log),
             create_agent_skills_distribution_router(logger=log)], database_url=url)
        harness.app.add_middleware(AuthorshipContextMiddleware)
        harness.core = CoreDouble(harness.engine)
        yield harness
        harness.close()


@pytest.fixture()
def h(module_h):
    """The harness with no skill, policy or alert of an earlier test."""
    global NOW
    NOW = datetime.now(timezone.utc)
    module_h.core.outcome = Outcome()
    module_h.core.outcomes.clear()
    module_h.core.clock = lambda: NOW
    with module_h.engine.begin() as c:
        c.execute(text("DELETE FROM agent_skills WHERE name LIKE 'rescan-%'"))
        c.execute(text("UPDATE agent_skills SET enabled = false WHERE status = 'PUBLISHED'"))
        c.execute(text("DELETE FROM agent_skill_admission_policies"))
        c.execute(text("DELETE FROM system_alerts"))
        c.execute(text("UPDATE tenants SET suspended = false"))
    return module_h


def _policy(h, tenant="t1", **change) -> None:
    now = h.client.get(POLICY, headers=h.headers(tenant)).json()
    scanners = change.pop("manual_scanners", None)
    if scanners is not None:
        now["policy"]["origins"]["manual"]["required_scanners"] = scanners
    r = h.client.put(POLICY, json={"expected_version": now["version"], "policy": {**now["policy"], **change}},
                     headers=h.headers(tenant))
    assert r.status_code == 200, r.text


def _published(h, tenant="t1", scan=True) -> str:
    """A skill whose origin requires the Cisco scanner, scanned clean at NOW,
    published and on."""
    if h.client.get(POLICY, headers=h.headers(tenant)).json()["version"] == 0:
        _policy(h, tenant, manual_scanners=[CISCO_SKILL_SCANNER])
    _n["i"] += 1
    r = h.client.post(BASE, json={"name": f"rescan-{_n['i']}", "description": "does a thing", "enabled": True,
                                  "skill_md_content": "# Thing\n\nDo it."}, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    sid = r.json()["skill"]["id"]
    assert h.client.post(f"{BASE}/{sid}/validate", headers=h.headers(tenant)).json()["valid"]
    if scan:
        _scan(h, sid, tenant=tenant)
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.limited_headers(tenant, PUBLISHER, username=f"reviewer-{tenant}"))
    assert r.status_code == 200, r.text
    return sid


def _scan(h, sid, outcome=None, tenant="t1", at=None):
    r = h.client.post(f"{BASE}/{sid}/scans", json={"scanners": [CISCO_SKILL_SCANNER]}, headers=h.headers(tenant))
    assert r.status_code == 202, r.text
    h.core.clock = lambda: at or NOW
    h.core.run(sid, outcome)


def _sweep(h, at=None, cursor=None) -> sweep.SweepResult:
    r = sweep.sweep(h.Factory, cursor, now=at or NOW)
    assert not r.failed, r
    return r


def _again(h, sid, at, outcome=None) -> sweep.SweepResult:
    """The sweep asks for the scan at `at`, the gateway runs it and the next
    pass judges it."""
    asked = _sweep(h, at)
    assert (sid, CISCO_SKILL_SCANNER) in asked.queued, asked
    h.core.clock = lambda: at
    h.core.run(sid, outcome)
    return _sweep(h, at)


def _skill(h, sid, tenant="t1") -> dict:
    r = h.client.get(f"{BASE}/{sid}", headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _alerts(h, sid) -> list:
    with h.engine.begin() as c:
        return [dict(r) for r in c.execute(text(
            "SELECT * FROM system_alerts WHERE resource_id = :s ORDER BY error_code"), {"s": sid}).mappings()]


def _audits(h, sid, action) -> list:
    with h.engine.begin() as c:
        return [r[0] for r in c.execute(text(
            "SELECT details FROM tenant_admin_audit_logs WHERE resource_id = :s AND action = :a ORDER BY timestamp, id"),
            {"s": sid, "a": action})]


def _results(h, sid) -> list:
    with h.engine.begin() as c:
        return [tuple(r) for r in c.execute(text(
            "SELECT r.outcome, r.action FROM agent_skill_rescan_results r JOIN agent_skill_scan_evidence e "
            "ON e.id = r.evidence_id WHERE r.skill_id = :s ORDER BY e.completed_at, e.id"), {"s": sid})]


def _accept(h, sid, kind="findings", scanner=CISCO_SKILL_SCANNER) -> None:
    r = h.client.post(f"{BASE}/{sid}/admission/exceptions", json={
        "scanner_id": scanner, "kind": kind, "reason": "looked at it",
        "expires_at": (NOW + 80 * DAY).isoformat()}, headers=h.limited_headers("t1", MANAGER, username="manager"))
    assert r.status_code == 201, r.text


# --------------------------------------------------------------------------- when


def test_a_published_version_is_scanned_again_when_its_evidence_is_old_and_only_once(h):
    sid = _published(h)
    assert _sweep(h, NOW + 7 * DAY - HOUR).queued == []
    assert _sweep(h, NOW + 7 * DAY).queued == [(sid, CISCO_SKILL_SCANNER)]
    assert _sweep(h, NOW + 8 * DAY).queued == [], "one is pending"
    (req,) = h.core.requests(sid)
    assert (req["trigger"], req["requested_by"]) == ("scheduled", rescan.ACTOR)
    assert req["deadline_at"] - req["created_at"] == timedelta(hours=2)
    h.core.clock = lambda: NOW + 8 * DAY
    h.core.run(sid)
    assert _sweep(h, NOW + 9 * DAY).queued == []
    assert _results(h, sid) == [("passed", "none"), ("passed", "none")]
    assert _alerts(h, sid) == [] and _skill(h, sid)["rescan_finding"] is None


def test_the_policy_sets_the_interval_and_zero_is_off(h):
    sid = _published(h)
    _policy(h, rescan_days=2)
    assert _sweep(h, NOW + 2 * DAY - HOUR).queued == []
    _policy(h, rescan_days=0)
    assert _sweep(h, NOW + 300 * DAY).queued == []
    _policy(h, rescan_days=2)
    assert _sweep(h, NOW + 2 * DAY).queued == [(sid, CISCO_SKILL_SCANNER)]


def test_another_scanner_version_makes_it_due_at_once(h, monkeypatch):
    sid = _published(h)
    monkeypatch.setitem(rescan.SCANNER_VERSIONS, CISCO_SKILL_SCANNER, "99.0.0")
    assert _sweep(h, NOW + HOUR).queued == [(sid, CISCO_SKILL_SCANNER)]


@pytest.mark.parametrize("change", ["enabled = false", "status = 'DEPRECATED'"])
def test_a_version_nobody_runs_is_not_scanned(h, change):
    sid = _published(h)
    with h.engine.begin() as c:
        c.execute(text(f"UPDATE agent_skills SET {change} WHERE id = :s"), {"s": sid})
    assert _sweep(h, NOW + 30 * DAY).queued == []


def test_a_scanner_the_origin_does_not_require_is_not_asked_and_one_required_later_is(h):
    _policy(h, manual_scanners=[])
    sid = _published(h)
    _scan(h, sid, BAD)
    assert _sweep(h, NOW + 30 * DAY).queued == []
    assert _results(h, sid) == [("not_required", "none")] * 2 and _alerts(h, sid) == []
    _policy(h, manual_scanners=[CISCO_SKILL_SCANNER, SKILLSPECTOR])
    # What was never judged, and what was never scanned, is due now.
    first = _sweep(h, NOW + HOUR).queued
    h.core.run(sid)
    assert {*first, *_sweep(h, NOW + HOUR).queued} == {(sid, CISCO_SKILL_SCANNER), (sid, SKILLSPECTOR)}


# --------------------------------------------------------------------------- whose turn


def test_a_tenant_has_one_scan_in_the_queue_and_every_tenant_its_turn(h, monkeypatch):
    many = [_published(h) for _ in range(4)]
    other = _published(h, "t2")
    at = NOW + 8 * DAY
    asked = {s for s, _ in _sweep(h, at).queued}
    assert len(asked) == 2 and other in asked and len(asked & set(many)) == 1
    assert _sweep(h, at).queued == []
    # One place in the installation: the next tick begins with the next tenant.
    for sid in asked:
        h.core.clock = lambda: at
        h.core.run(sid)
    second = _published(h, "t2")
    monkeypatch.setattr(sweep, "MAX_PENDING", 1)
    cursor, turns = sweep.Cursor(), []
    for _ in range(3):
        ((sid, _scanner),) = _sweep(h, at, cursor).queued
        assert _sweep(h, at, cursor).queued == [], "the place is taken"
        turns.append("t2" if sid == second else "t1")
        h.core.clock = lambda: at
        h.core.run(sid)
    assert turns in (["t1", "t2", "t1"], ["t2", "t1", "t1"])


def test_the_scan_that_is_due_the_longest_comes_first(h):
    newer = _published(h)
    older = _published(h)
    _scan(h, newer, at=NOW + 2 * DAY)
    assert _sweep(h, NOW + 20 * DAY).queued == [(older, CISCO_SKILL_SCANNER)]


def test_a_suspended_tenants_scans_wait_and_take_no_place(h, monkeypatch):
    held, going = _published(h), _published(h, "t2")
    at = NOW + 8 * DAY
    assert len(_sweep(h, at).queued) == 2
    h.core.clock = lambda: at
    h.core.run(going)
    with h.engine.begin() as c:
        c.execute(text("UPDATE tenants SET suspended = true WHERE id = 't1'"))
    monkeypatch.setattr(sweep, "MAX_PENDING", 1)
    # Its queued scan holds the only place until its deadline, not longer.
    later = at + 8 * DAY
    assert _sweep(h, at + HOUR).queued == []
    assert _sweep(h, later).queued == [(going, CISCO_SKILL_SCANNER)]
    with h.engine.begin() as c:
        c.execute(text("DELETE FROM agent_skill_scan_requests WHERE status = 'queued'"))
    assert held not in {s for s, _ in _sweep(h, later).queued}


def test_a_persons_scan_takes_the_place_of_a_scheduled_one_that_has_not_begun(h):
    sid = _published(h)
    _sweep(h, NOW + 8 * DAY)
    ask = lambda: h.client.post(f"{BASE}/{sid}/scans", json={"scanners": [CISCO_SKILL_SCANNER]},  # noqa: E731
                                headers=h.headers("t1")).json()["requests"]
    (mine,) = ask()
    assert mine["trigger"] == "manual"
    assert [r["id"] for r in h.core.requests(sid)] == [mine["id"]]
    assert _sweep(h, NOW + 8 * DAY).queued == [], "the person's scan is the scan"
    h.core.run(sid)
    # One the gateway runs already is the scan: it is not taken away.
    _sweep(h, NOW + 16 * DAY)
    (running,) = h.core.requests(sid)
    h.core.claim(running["id"])
    assert [r["id"] for r in ask()] == [running["id"]]


# --------------------------------------------------------------------------- a bad result


def test_a_bad_result_alerts_is_audited_and_marks_the_version_once(h):
    sid = _published(h)
    assert _again(h, sid, NOW + 8 * DAY, BAD).switched_off == []
    (alert,) = _alerts(h, sid)
    assert (alert["tenant_id"], alert["severity"], alert["status"], alert["occurrence_count"]) == (
        "t1", "critical", "active", 1)
    assert rescan.NOT_RECALLED in alert["message"] and "still on" in alert["message"]
    (audit,) = _audits(h, sid, "agent_skill_rescan_findings")
    assert (audit["actor"], audit["switched_off"], audit["max_severity"]) == (rescan.ACTOR, False, "critical")
    skill = _skill(h, sid)
    assert skill["enabled"] is True
    assert skill["rescan_finding"]["scanner_id"] == CISCO_SKILL_SCANNER
    assert skill["rescan_finding"]["switched_off"] is False
    listed = h.client.get(BASE, headers=h.headers("t1")).json()["skills"]
    assert listed[sid]["rescan_finding"] == skill["rescan_finding"]
    assert [s for s, v in listed.items() if v["rescan_finding"]] == [sid]
    # The same evidence is told of once.
    assert _sweep(h, NOW + 9 * DAY).judged == []
    assert _alerts(h, sid)[0]["occurrence_count"] == 1 and len(_audits(h, sid, "agent_skill_rescan_findings")) == 1
    # The next one is the same alert again.
    _again(h, sid, NOW + 16 * DAY, BAD)
    (alert,) = _alerts(h, sid)
    assert alert["occurrence_count"] == 2


def test_findings_the_policy_accepts_do_nothing(h):
    sid = _published(h)
    _again(h, sid, NOW + 8 * DAY, findings(Severity.MEDIUM))
    assert _alerts(h, sid) == [] and _skill(h, sid)["rescan_finding"] is None


def test_a_scan_by_hand_that_finds_something_is_judged_the_same(h):
    sid = _published(h)
    _sweep(h)
    _scan(h, sid, BAD, at=NOW + DAY)
    _sweep(h, NOW + DAY)
    assert len(_alerts(h, sid)) == 1


def test_the_version_is_switched_off_only_when_the_policy_says_so_and_once_per_evidence(h):
    sid = _published(h)
    _policy(h, on_bad_rescan="switch_off")
    authors = _skill(h, sid)["content_authors"]
    assert _again(h, sid, NOW + 8 * DAY, BAD).switched_off == [("t1", sid)]
    skill = _skill(h, sid)
    assert (skill["enabled"], skill["updated_by"], skill["status"]) == (False, rescan.ACTOR, "published")
    assert skill["content_authors"] == authors
    assert skill["rescan_finding"]["switched_off"] is True
    (alert,) = _alerts(h, sid)
    assert "switched the version off" in alert["message"] and rescan.NOT_RECALLED in alert["message"]
    change = _audits(h, sid, "agent_skill_update")[-1]
    assert change["changes"]["enabled"] == {"before": True, "after": False} and change["actor"] == rescan.ACTOR
    # An administrator switches it on again: the same evidence does nothing more.
    r = h.client.patch(f"{BASE}/{sid}", json={"enabled": True}, headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["skill"]["rescan_finding"]["switched_off"] is False
    assert _sweep(h, NOW + 9 * DAY).switched_off == [] and _skill(h, sid)["enabled"] is True
    # A new scan that finds it again does.
    assert _again(h, sid, NOW + 16 * DAY, BAD).switched_off == [("t1", sid)]


def test_with_an_exception_the_version_stays_on_and_the_mark_and_the_alert_go(h):
    sid = _published(h)
    _policy(h, on_bad_rescan="switch_off")
    _again(h, sid, NOW + 8 * DAY, BAD)
    _accept(h, sid)
    assert _skill(h, sid)["rescan_finding"] is None
    h.client.patch(f"{BASE}/{sid}", json={"enabled": True}, headers=h.headers("t1"))
    assert _again(h, sid, NOW + 16 * DAY, BAD).switched_off == []
    assert _skill(h, sid)["enabled"] is True
    assert [a["status"] for a in _alerts(h, sid)] == ["resolved"]


def test_each_tenants_versions_are_judged_by_its_own_policy(h):
    mine, theirs = _published(h), _published(h, "t2")
    _policy(h, "t2", on_bad_rescan="switch_off")
    at = NOW + 8 * DAY
    _sweep(h, at)
    h.core.clock = lambda: at
    h.core.run(mine, BAD)
    h.core.run(theirs, BAD)
    assert _sweep(h, at).switched_off == [("t2", theirs)]
    assert _skill(h, mine)["enabled"] is True and _skill(h, theirs, "t2")["enabled"] is False
    assert {a["tenant_id"] for a in _alerts(h, theirs)} == {"t2"}


def test_a_version_somebody_has_locked_is_left_for_the_next_tick(h):
    sid = _published(h)
    at = NOW + 8 * DAY
    db = h.Factory()
    try:
        db.query(AgentSkill).filter(AgentSkill.id == sid).with_for_update().one()
        r = _sweep(h, at)
        assert r.queued == [] and r.judged == [] and sid in r.skipped
    finally:
        db.rollback()
        db.close()
    assert _sweep(h, at).queued == [(sid, CISCO_SKILL_SCANNER)]


def test_one_version_that_fails_does_not_stop_the_others(h, monkeypatch):
    broken, fine = sorted([_published(h), _published(h)])
    judge = rescan.judge

    def fails(db, skill, *a):
        if skill.id == broken:
            raise RuntimeError("x")
        return judge(db, skill, *a)

    monkeypatch.setattr(rescan, "judge", fails)
    r = sweep.sweep(h.Factory, now=NOW)
    assert (r.failed, r.judged) == ([broken], [fine])
    monkeypatch.undo()
    assert _sweep(h).judged == [broken]


# --------------------------------------------------------------------------- a scan that fails


FAILURES = [
    Outcome.failure(ScanStatus.ERROR, "runner_unavailable"),
    Outcome.failure(ScanStatus.TIMEOUT, "runner_timeout"),
    Outcome.failure(ScanStatus.NOT_RUN, "scanner_unavailable"),
    Outcome(ScanStatus.INCOMPLETE, max_severity=Severity.CRITICAL, findings=BAD.findings,
            incomplete_reasons=["runtime_limit"]),
]


@pytest.mark.parametrize("failure", FAILURES, ids=lambda o: o.status.value)
def test_a_scan_that_fails_switches_nothing_off_is_tried_again_and_alerts_the_third_time(h, failure):
    sid = _published(h)
    _policy(h, on_bad_rescan="switch_off")
    at = NOW + 8 * DAY
    _again(h, sid, at, failure)
    assert _alerts(h, sid) == []
    assert _sweep(h, at + HOUR / 2).queued == []
    _again(h, sid, at + HOUR, failure)
    assert _alerts(h, sid) == []
    assert _sweep(h, at + 3 * HOUR).queued == []
    _again(h, sid, at + 7 * HOUR, failure)
    (alert,) = _alerts(h, sid)
    assert (alert["error_code"], alert["severity"]) == ("skill_rescan_failed", "medium")
    assert "Nothing was switched off" in alert["message"]
    assert _skill(h, sid)["enabled"] is True and _skill(h, sid)["rescan_finding"] is None
    # From then on at most once a day; a partial analysis in its ordinary turn.
    partial = failure.status == ScanStatus.INCOMPLETE
    assert _sweep(h, at + 30 * HOUR).queued == []
    assert bool(_sweep(h, at + 32 * HOUR).queued) is not partial
    if partial:
        assert _sweep(h, at + 7 * HOUR + 7 * DAY).queued
    h.core.clock = lambda: at + 200 * HOUR
    h.core.run(sid)
    _sweep(h, at + 200 * HOUR)
    assert _alerts(h, sid)[0]["status"] == "resolved"


def test_a_failure_an_exception_accepts_does_not_alert(h):
    sid = _published(h)
    _accept(h, sid, "scanner_failure")
    for n in range(1, 4):
        _again(h, sid, NOW + 8 * n * DAY, FAILURES[0])
    assert _alerts(h, sid) == []


def _requirement(h, sid) -> tuple:
    d = h.client.get(f"{BASE}/{sid}/admission", headers=h.headers("t1")).json()["admission"]
    r = next(r for r in d["requirements"] if r["requirement"] == f"scanner:{CISCO_SKILL_SCANNER}")
    return r["satisfied"], r["state"]


def test_a_scheduled_scan_takes_no_result_away_by_waiting_or_failing(h):
    sid = _published(h)
    h.client.put(f"{BASE}/{sid}/distribution", json={"enabled": True}, headers=h.limited_headers("t1", PUBLISHER))
    distributed = lambda: h.client.get(f"{BASE}/{sid}/distribution",  # noqa: E731
                                       headers=h.headers("t1")).json()["distributable"]
    assert distributed()
    _sweep(h, NOW + 8 * DAY)
    assert _requirement(h, sid) == (True, "clean")
    h.core.clock = lambda: NOW + HOUR
    h.core.run(sid, FAILURES[0])
    assert _requirement(h, sid) == (True, "clean") and distributed()
    # What it finds counts at once.
    _sweep(h, NOW + 8 * DAY)
    h.core.clock = lambda: NOW + 2 * HOUR
    h.core.run(sid, BAD)
    assert _requirement(h, sid) == (False, "findings") and not distributed()
    # A failure does not take findings away either.
    _sweep(h, NOW + 16 * DAY)
    h.core.clock = lambda: NOW + 3 * HOUR
    h.core.run(sid, FAILURES[0])
    assert _requirement(h, sid) == (False, "findings")


def test_a_failure_by_hand_and_a_stale_result_still_count(h):
    sid = _published(h)
    _sweep(h, NOW + 8 * DAY)
    h.core.clock = lambda: NOW + HOUR
    h.core.run(sid, FAILURES[0])
    _scan(h, sid, FAILURES[1], at=NOW + 2 * HOUR)
    assert _requirement(h, sid) == (False, "timeout")
    old = _published(h)
    from app.services.agent_skill_admission import decision, policy
    _sweep(h, NOW + 40 * DAY)
    h.core.clock = lambda: NOW + 40 * DAY
    for s in (sid, old):
        h.core.run(s, FAILURES[0])
    _sweep(h, NOW + 40 * DAY)
    h.core.run(old, FAILURES[0])
    db = h.Factory()
    try:
        d = decision.evaluate(db, db.get(AgentSkill, old), policy.current(db, "t1"), now=NOW + 40 * DAY)
    finally:
        db.close()
    assert next(r for r in d.requirements if r.requirement.startswith("scanner:")).state == "error"


# --------------------------------------------------------------------------- the database, the loop


def test_the_database_holds_a_result_to_its_evidence_and_fixes_it(h):
    sid, other = _published(h), _published(h)
    _sweep(h)
    for statement in (
        "UPDATE agent_skill_rescan_results SET outcome = 'findings' WHERE skill_id = :s",
        "INSERT INTO agent_skill_rescan_results SELECT id || 'x', tenant_id, skill_id, evidence_id, content_hash, "
        "scanner_id, outcome, action, policy_version, created_at FROM agent_skill_rescan_results WHERE skill_id = :s",
        "INSERT INTO agent_skill_rescan_results SELECT id || 'x', tenant_id, :o, evidence_id, content_hash, "
        "scanner_id, outcome, action, policy_version, created_at FROM agent_skill_rescan_results WHERE skill_id = :s",
    ):
        with pytest.raises(Exception, match="brutor:|uq_skill_rescan_result_evidence"):
            with h.engine.begin() as c:
                c.execute(text(statement), {"s": sid, **({"o": other} if ":o" in statement else {})})


def test_the_loop_sweeps_and_tells_the_gateways(h):
    sid = _published(h)
    _policy(h, on_bad_rescan="switch_off")
    _sweep(h)
    _scan(h, sid, BAD, at=NOW + HOUR)
    sent = []

    class Redis:
        async def publish(self, _channel, message):
            sent.append(json.loads(message))

    async def run():
        task = sweep.start_skill_rescan_scheduler(h.Factory, redis=Redis, engine=h.engine, interval_seconds=0.05)
        for _ in range(100):
            await asyncio.sleep(0.05)
            if sent:
                break
        task.cancel()

    asyncio.run(run())
    assert sent == [{"type": "skill", "action": "update", "tenant_id": "t1", "id": sid}]
    assert _skill(h, sid)["enabled"] is False
