# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A distribution clearance recovers on its own (`app/services/agent_skill_clearance_sweep.py`).

The database forgets a version's clearance on new scan evidence, an exception
change and a new policy version. Scans are settled by the Core Gateway's scan
worker, which never decides admission, so the Control Plane's sweep decides
every forgotten or lapsed clearance again, in a bounded background task:

* a scan the core settles is cleared within one sweep, with nobody reading
  the state; the scheduler does it within its interval;
* findings at or above the policy's threshold never produce an admitted
  clearance, however often the sweep runs (idempotent: a decided version is
  not decided again until something it rests on changes);
* a late scan of an older content hash never clears the newer one;
* evidence written while a decision is in flight never leaves a clearance
  behind (the forget triggers and the decision serialise on the version's
  row), whichever comes first;
* each tenant's versions are decided under that tenant's policy;
* two Control Plane workers never decide one version twice (the scheduler's
  lease, and `SKIP LOCKED` under it); a tick is bounded and resumes;
* a version that is no longer distributable loses its clearance; a failing
  version does not stop the others.

On Postgres (the triggers, the row locks and the advisory lease are the
database's).
"""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event, text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.api.v1.endpoints.admin.agent_skills_distribution import create_agent_skills_distribution_router
from app.constants.agent_skill_admission import CISCO_SKILL_SCANNER, ScanStatus, Severity
from app.core.logging_system import BrutorLogger
from app.middleware.authorship import AuthorshipContextMiddleware
from app.services import agent_skill_clearance_sweep as sweep
from app.services import agent_skill_distribution as distribution
from app.services.scheduler_leader import LEASE_CLASSID, lock_key
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.skill_scan_core_double import CoreDouble, Outcome, findings
from tests.test_skill_distribution import (
    BASE,
    MANAGER,
    POLICY,
    PUBLISHER,
    _clearance_row,
    _published_zip,
    _scan,
    _state,
    pytestmark,  # noqa: F401 - the same Postgres gate
)

_n = {"i": 0}


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_clr_sweep"):
        log = BrutorLogger("test-skill-clearance-sweep")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=log), create_agent_skills_admission_router(logger=log),
             create_agent_skills_distribution_router(logger=log)], database_url=url)
        harness.app.add_middleware(AuthorshipContextMiddleware)
        harness.core = CoreDouble(harness.engine)
        harness.url = url
        yield harness
        harness.close()


@pytest.fixture()
def scanner(h):
    h.core.outcome = Outcome()
    h.core.outcomes.clear()
    return h.core


def _sweep(h, **kw) -> sweep.SweepResult:
    return sweep.sweep(h.Factory, **kw)


def _manual(h, tenant="t1") -> dict:
    _n["i"] += 1
    r = h.client.post(BASE, json={"name": f"clr-skill-{_n['i']}", "description": "does a thing",
                                  "skill_md_content": "# Thing\n\nDo it."}, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    sid = r.json()["skill"]["id"]
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.headers(tenant))
    assert r.status_code == 200, r.text
    return r.json()["skill"]


def _on(h, sid, tenant="t1") -> dict:
    r = h.client.put(f"{BASE}/{sid}/distribution", json={"enabled": True},
                     headers=h.limited_headers(tenant, PUBLISHER))
    assert r.status_code == 200, r.text
    return r.json()


def _forget(h, *sids) -> None:
    """What the database does on new evidence: the clearance is gone."""
    with h.engine.begin() as c:
        c.execute(text("DELETE FROM agent_skill_distribution_clearances WHERE skill_id = ANY(:s)"),
                  {"s": list(sids)})


def _row(h, sid):
    with h.engine.begin() as c:
        return c.execute(text("SELECT * FROM agent_skill_distribution_clearances WHERE skill_id = :s"),
                         {"s": sid}).mappings().first()


def _drain(h) -> None:
    """Decide everything earlier tests left behind, so a test sees only its own."""
    while True:
        r = _sweep(h)
        if r.resume_after is None:
            return


# --------------------------------------------------------------------------- recovery


def test_a_scan_settled_by_the_core_is_cleared_by_the_next_sweep(h, scanner):
    skill = _published_zip(h)
    sid = skill["id"]
    assert _on(h, sid)["distributable"] is True
    _drain(h)
    # The core's scan worker settles a rescan: the database forgets the
    # clearance and nobody reads the state afterwards.
    _scan(h, sid)
    assert _clearance_row(h, sid) is None
    r = _sweep(h)
    assert r.decided == [sid] and r.failed == [], r
    row = _row(h, sid)
    assert row["admitted"] is True and row["content_hash"] == skill["content_hash"]
    assert row["decided_by"] == sweep.DECIDED_BY and row["tenant_id"] == "t1"
    assert row["refused"] == [] and row["valid_until"] is not None
    assert _state(h, sid)["distributable"] is True


def test_the_scheduler_clears_within_its_interval(h, scanner):
    skill = _published_zip(h)
    sid = skill["id"]
    _on(h, sid)
    _scan(h, sid)
    assert _clearance_row(h, sid) is None

    async def run() -> float:
        started = time.monotonic()
        task = sweep.start_distribution_clearance_scheduler(h.Factory, engine=h.engine, interval_seconds=0.05)
        try:
            while time.monotonic() - started < 10:
                await asyncio.sleep(0.02)
                row = await asyncio.to_thread(_clearance_row, h, sid)
                if row is not None:
                    return time.monotonic() - started
            raise AssertionError("no clearance within 10 s")
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    assert asyncio.run(run()) < 10
    assert _clearance_row(h, sid).admitted is True


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_findings_at_or_above_the_threshold_never_produce_a_clearance(h, scanner, severity):
    skill = _published_zip(h)
    sid = skill["id"]
    _on(h, sid)
    _drain(h)
    _scan(h, sid, findings(severity))
    first = _sweep(h)
    assert first.decided == [sid], first
    row = _row(h, sid)
    assert row["admitted"] is False
    assert any(x["requirement"] == "scanner:cisco-skill-scanner" and x["state"] == "findings"
               for x in row["refused"]), row["refused"]
    # Idempotent: decided once, the refusal stands until an input changes.
    for _ in range(3):
        again = _sweep(h)
        assert sid not in again.decided, again
    assert _row(h, sid)["decided_at"] == row["decided_at"]
    state = _state(h, sid)
    assert state["distributable"] is False and state["blocked_by"] == ["admission_blocks"]


def test_findings_below_the_threshold_are_cleared(h, scanner):
    skill = _published_zip(h)
    sid = skill["id"]
    _on(h, sid)
    _scan(h, sid, findings(Severity.MEDIUM))
    _sweep(h)
    assert _row(h, sid)["admitted"] is True


def test_a_late_scan_of_an_older_content_hash_never_clears_the_newer_one(h, scanner):
    """H1's scan is still queued when the version is edited and validated as
    H2; H2 is published on a scanner-failure exception, which is then
    revoked (refused). H1's clean scan settling late forgets the clearance;
    the sweep decides H2 again, and H1's evidence clears nothing."""
    name = f"clr-race-{_n['i']}"
    _n["i"] += 1
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/SKILL.md", f"---\nname: {name}\ndescription: raced thing\n---\n# Raced\n")
        z.writestr(f"{name}/scripts/run.py", "print('one')\n")
    r = h.client.post(f"{BASE}/import", files=[("files", ("skills.zip", buf.getvalue(), "application/zip"))],
                      headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    sid = next(x["skill_id"] for x in r.json()["results"] if x["status"] == "imported")
    assert h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1")).json()["valid"]
    assert h.client.post(f"{BASE}/{sid}/scans", json={}, headers=h.headers("t1")).status_code == 202
    h1 = {q["content_hash"] for q in h.core.requests(sid)}
    assert len(h1) == 1
    (h1,) = h1
    # Edited (back to draft) and validated again: H2.
    r = h.client.patch(f"{BASE}/{sid}", json={"skill_md_content": "# Raced, edited\n"},
                       headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert h.client.post(f"{BASE}/{sid}/validate", headers=h.headers("t1")).json()["valid"]
    assert h.client.post(f"{BASE}/{sid}/scans", json={}, headers=h.headers("t1")).status_code == 202
    for q in h.core.requests(sid):
        if q["content_hash"] != h1:
            assert h.core.claim(q["id"])
            outcome = Outcome.failure(ScanStatus.TIMEOUT, "timeout") if q["scanner_id"] == CISCO_SKILL_SCANNER \
                else Outcome()
            assert h.core.settle_request(q["id"], outcome)
    granter = h.limited_headers("t1", MANAGER, username="clr_granter")
    r = h.client.post(f"{BASE}/{sid}/admission/exceptions",
                      json={"scanner_id": CISCO_SKILL_SCANNER, "kind": "scanner_failure", "reason": "outage",
                            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()},
                      headers=granter)
    assert r.status_code in (200, 201), r.text
    exc_id = r.json().get("id") or r.json()["exception"]["id"]
    r = h.client.post(f"{BASE}/{sid}/publish", headers=h.limited_headers("t1", PUBLISHER, username="clr_reviewer"))
    assert r.status_code == 200, r.text
    h2 = r.json()["skill"]["content_hash"]
    assert h2 != h1
    assert h.client.patch(f"{BASE}/{sid}", json={"enabled": True}, headers=h.headers("t1")).status_code == 200
    assert _on(h, sid)["distributable"] is True
    r = h.client.post(f"{BASE}/{sid}/admission/exceptions/{exc_id}/revoke", json={"reason": "over"},
                      headers=granter)
    assert r.status_code == 200, r.text
    assert _row(h, sid)["admitted"] is False
    _drain(h)

    # H1's scan settles now, clean.
    (late,) = [q for q in h.core.requests(sid) if q["content_hash"] == h1 and q["scanner_id"] == CISCO_SKILL_SCANNER]
    assert h.core.claim(late["id"])
    assert h.core.settle_request(late["id"], Outcome())
    assert _clearance_row(h, sid) is None
    r = _sweep(h)
    assert sid in r.decided
    row = _row(h, sid)
    assert row["content_hash"] == h2 and row["admitted"] is False


# --------------------------------------------------------------------------- races


def _gated_core(h):
    """A core scan worker whose settlement stops just before its commit,
    holding what its INSERT took, until `gate` is set."""
    engine = create_engine(h.url, future=True)
    reached, gate = threading.Event(), threading.Event()

    @event.listens_for(engine, "commit")
    def _hold(_conn):
        reached.set()
        assert gate.wait(30)

    return CoreDouble(engine), engine, reached, gate


def test_evidence_in_flight_while_the_sweep_runs_never_leaves_a_clearance_behind(h, scanner):
    skill = _published_zip(h)
    sid = skill["id"]
    _on(h, sid)
    _forget(h, sid)  # a candidate: its clearance was forgotten
    assert h.client.post(f"{BASE}/{sid}/scans", json={}, headers=h.headers("t1")).status_code == 202
    (req,) = [q for q in h.core.requests(sid) if q["scanner_id"] == CISCO_SKILL_SCANNER]
    assert h.core.claim(req["id"])
    core, engine, reached, gate = _gated_core(h)
    t = None
    try:
        t = threading.Thread(target=core.settle_request, args=(req["id"], findings(Severity.HIGH)))
        t.start()
        assert reached.wait(10)
        # The evidence row is written (uncommitted). The sweep must not
        # decide from the evidence it cannot see yet.
        r = _sweep(h)
        assert sid not in r.decided, r
        assert sid in r.skipped, r
    finally:
        gate.set()
        if t is not None:
            t.join(10)
        engine.dispose()
    row = _row(h, sid)
    assert row is None or row["admitted"] is False, dict(row)
    r = _sweep(h)
    assert sid in r.decided
    assert _row(h, sid)["admitted"] is False


def test_an_exception_revoked_while_a_decision_is_in_flight_forgets_it(h, scanner, monkeypatch):
    """The sweep has decided from an exception (admitted) and not stored it
    yet when the exception is revoked by another transaction. The revocation
    waits for the decision and then forgets it; it never survives."""
    skill = _published_zip(h)
    sid = skill["id"]
    _on(h, sid)
    _scan(h, sid, Outcome.failure(ScanStatus.TIMEOUT, "timeout"))
    granter = h.limited_headers("t1", MANAGER, username="clr_granter2")
    r = h.client.post(f"{BASE}/{sid}/admission/exceptions",
                      json={"scanner_id": CISCO_SKILL_SCANNER, "kind": "scanner_failure", "reason": "outage",
                            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()},
                      headers=granter)
    assert r.status_code in (200, 201), r.text
    exc_id = r.json().get("id") or r.json()["exception"]["id"]
    assert _row(h, sid)["admitted"] is True
    _forget(h, sid)
    real = distribution.service.distribution_decision
    seen = {}

    def revoke():
        with h.engine.begin() as c:
            c.execute(text("UPDATE agent_skill_admission_exceptions SET revoked_at = now(), "
                           "revoked_by = 'other', revoke_reason = 'raced' WHERE id = :e"), {"e": exc_id})
        seen["revoked"] = True

    def decide_then_revoked(db, s):
        d = real(db, s)  # decided from the exception it sees
        if s.id == sid and "thread" not in seen:
            seen["admitted"] = d.admitted
            t = threading.Thread(target=revoke)
            seen["thread"] = t
            t.start()
            # Let the revocation run as far as it can: blocked on the
            # version's row, or (the defect) committed.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and t.is_alive() and not _waiting_on_lock(h):
                time.sleep(0.02)
        return d

    monkeypatch.setattr(distribution.service, "distribution_decision", decide_then_revoked)
    r = _sweep(h)
    assert sid in r.decided
    seen["thread"].join(10)
    assert seen.get("revoked") is True
    assert seen["admitted"] is True  # the decision in flight would have cleared it
    row = _row(h, sid)
    assert row is None, dict(row)
    monkeypatch.undo()
    _sweep(h)
    assert _row(h, sid)["admitted"] is False


def _waiting_on_lock(h) -> bool:
    with h.engine.begin() as c:
        return bool(c.execute(text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND wait_event_type = 'Lock'")).scalar())


# --------------------------------------------------------------------------- tenants


def test_each_tenant_is_decided_under_its_own_policy(h):
    a, b = _manual(h, "t1"), _manual(h, "t2")
    _on(h, a["id"], "t1")
    _on(h, b["id"], "t2")
    cur = h.client.get(POLICY, headers=h.headers("t2")).json()
    pol = cur["policy"]
    pol["trusted_origins"] = [o for o in pol["trusted_origins"] if o != "manual"]
    r = h.client.put(POLICY, json={"expected_version": cur["version"], "policy": pol, "reason": "t2 strict"},
                     headers=h.limited_headers("t2", MANAGER))
    assert r.status_code == 200, r.text
    t2_version = r.json()["version"]
    t1_version = h.client.get(POLICY, headers=h.headers("t1")).json()["version"]
    _forget(h, a["id"], b["id"])
    r = _sweep(h)
    assert {a["id"], b["id"]} <= set(r.decided)
    ra, rb = _row(h, a["id"]), _row(h, b["id"])
    assert ra["tenant_id"] == "t1" and ra["admitted"] is True and ra["policy_version"] == t1_version
    assert rb["tenant_id"] == "t2" and rb["admitted"] is False and rb["policy_version"] == t2_version


# --------------------------------------------------------------------------- workers, bounds, hygiene


def test_two_workers_never_decide_one_version_twice(h):
    _drain(h)
    ids = [_manual(h)["id"] for _ in range(6)]
    for sid in ids:
        _on(h, sid)
    _forget(h, *ids)
    barrier = threading.Barrier(2)
    results = []

    def worker():
        barrier.wait()
        results.append(_sweep(h))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    decided = [sid for r in results for sid in r.decided]
    assert sorted(decided) == sorted(ids), results
    assert all(_row(h, sid)["admitted"] is True for sid in ids)


def test_the_tick_runs_only_on_the_worker_holding_the_lease(h):
    sid = _manual(h)["id"]
    _on(h, sid)
    _forget(h, sid)
    with h.engine.connect() as c:
        assert c.execute(text("SELECT pg_try_advisory_lock(:c, :o)"),
                         {"c": LEASE_CLASSID, "o": lock_key(sweep.LEASE)}).scalar() is True
        try:
            assert sweep.tick(h.Factory, sweep.Cursor(), engine=h.engine) is None
            assert _row(h, sid) is None
        finally:
            c.execute(text("SELECT pg_advisory_unlock(:c, :o)"), {"c": LEASE_CLASSID, "o": lock_key(sweep.LEASE)})
            c.commit()
    r = sweep.tick(h.Factory, sweep.Cursor(), engine=h.engine)
    assert r is not None and sid in r.decided


def test_a_tick_is_bounded_and_the_next_one_resumes(h):
    _drain(h)
    ids = sorted(_manual(h)["id"] for _ in range(3))
    for sid in ids:
        _on(h, sid)
    _forget(h, *ids)
    cursor = sweep.Cursor()
    seen = []
    for _ in range(3):
        r = sweep.tick(h.Factory, cursor, engine=h.engine, max_decisions=1)
        assert len(r.decided) == 1, r
        seen += r.decided
    assert seen == ids
    assert cursor.after is None  # the pass completed: the next one starts over


def test_lapsed_and_stale_clearances_are_decided_again(h):
    _drain(h)
    lapsed, stale = _manual(h)["id"], _manual(h)["id"]
    _on(h, lapsed)
    _on(h, stale)
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skill_distribution_clearances SET valid_until = now() - interval '1 second' "
                       "WHERE skill_id = :s"), {"s": lapsed})
        c.execute(text("UPDATE agent_skill_distribution_clearances SET policy_version = policy_version + 7 "
                       "WHERE skill_id = :s"), {"s": stale})
    r = _sweep(h)
    assert sorted(r.decided) == sorted([lapsed, stale]), r
    assert _row(h, lapsed)["valid_until"] is None and _row(h, lapsed)["admitted"] is True
    assert _row(h, stale)["policy_version"] != _row(h, lapsed)["policy_version"] + 7


def test_a_version_no_longer_distributable_loses_its_clearance(h):
    _drain(h)
    sid = _manual(h)["id"]
    _on(h, sid)
    with h.engine.begin() as c:
        c.execute(text("UPDATE agent_skills SET distribution_enabled = false WHERE id = :s"), {"s": sid})
    r = _sweep(h)
    assert r.decided == [sid]
    assert _row(h, sid) is None


def test_a_failing_version_does_not_stop_the_others(h, monkeypatch):
    _drain(h)
    bad, good = _manual(h)["id"], _manual(h)["id"]
    _on(h, bad)
    _on(h, good)
    _forget(h, bad, good)
    real = distribution.refresh

    def refresh(db, skill, *, decided_by):
        if skill.id == bad:
            raise RuntimeError("boom")
        return real(db, skill, decided_by=decided_by)

    monkeypatch.setattr(distribution, "refresh", refresh)
    r = _sweep(h)
    assert r.failed == [bad] and good in r.decided
    assert _row(h, bad) is None and _row(h, good)["admitted"] is True
