# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run-policy findings in the Assurance Inbox (category `run_policy`).

* **Audit hits.** A run policy in audit mode that would have refused or held
  steps raises one item per AI System, policy and UTC day, never one per
  hit: "Run policy '<id>' in audit mode would have refused <n> step(s)
  today", with `n` kept current as more hits arrive, and the runs to open.
  A pass, or a verdict of an enforce policy (which acted, and is counted on
  the run), raises nothing. Yesterday's count is finished on the next day's
  first sweep.
* **The history limit.** A run that reached 80 % of a published history
  limit raises one warning; one that reached a limit raises one critical
  item; a run whose history lost rows raises one critical item. Each is
  raised once per run and level (a resolved item is not raised again) and
  links the run's timeline and the limits section of the docs. An open run
  has no ledger row yet: its event count, read from its history, raises the
  same items.

The sweep runs on SQLite and, with BRUTOR_PG_TESTS=1, on a throwaway Postgres
database.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.ai_system_run import AISystemRun
from app.database.models.assurance_inbox import INBOX_CATEGORIES, INBOX_STATE_RESOLVED, AssuranceInboxItem
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from app.services import run_history_inbox as inbox
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

TENANT = "t1"
SYSTEM = "sys-loans"
NOW = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)
DOCS = "https://docs.brutor.ai/governance/run-policies/#limits"


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([], logger_name="test-run-history-inbox")
    else:
        if os.environ.get("BRUTOR_PG_TESTS") != "1":
            pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)")
        databases = throwaway_pg_database("run_history_inbox")
        url = next(databases)
        harness = build_admin_harness([], logger_name="test-run-history-inbox", database_url=url)
    s = harness.Factory()
    s.add(ResourceGroup(id=SYSTEM, tenant_id=TENANT, name="Loan screening", group_type=GroupType.AI_SYSTEM,
                        hierarchy_level=0, is_active=True))
    s.flush()
    s.add(RunPolicy(tenant_id=TENANT, group_id=SYSTEM, id="kyc-first", kind="requires", definition={},
                    effect="deny", mode="audit", version=1, enabled=True))
    s.add(RunPolicy(tenant_id=TENANT, group_id=SYSTEM, id="no-export", kind="forbids_after", definition={},
                    effect="deny", mode="enforce", version=1, enabled=True))
    s.commit()
    s.close()
    try:
        yield harness
    finally:
        harness.close()
        if request.param == "postgres":
            next(databases, None)


_seq = iter(range(1, 10_000))


def _decision(s, *, policy="kyc-first", mode="audit", verdict="deny", at=NOW - timedelta(hours=1), root="run-a"):
    s.add(RunPolicyDecision(
        tenant_id=TENANT, root_task_id=root, seq=next(_seq), proxy_log_id="log-1", ai_system_id=SYSTEM,
        policy_id=policy, policy_version=1, kind="requires", verdict=verdict, mode=mode,
        reason=None if verdict == "pass" else "no_event", relied_on_seqs=[], decided_at=at,
    ))


def _run(s, root, **over):
    s.add(AISystemRun(id=f"run-{root}", tenant_id=TENANT, root_task_id=root, ai_system_id=SYSTEM,
                      started_at=NOW - timedelta(hours=2), ended_at=NOW - timedelta(minutes=5),
                      terminal_state="completed", finalized_by="explicit", **over))


def _event(s, root, seq):
    s.add(RunEventFact(tenant_id=TENANT, root_task_id=root, seq=seq, proxy_log_id=f"log-{seq}",
                       decided_at=NOW - timedelta(minutes=1), durability="async", ai_system_id=SYSTEM,
                       action="mcp:bureau/verify", decision="allowed", phase="response",
                       provenance="gateway_observed", occurred_at=NOW - timedelta(minutes=1), facts_state="none"))


def _sweep(h, now=NOW):
    s = h.Factory()
    try:
        raised = inbox.sweep(s, now=now)
        s.commit()
        return raised
    finally:
        s.close()


def _items(h, prefix=""):
    s = h.Factory()
    try:
        return sorted((i for i in s.query(AssuranceInboxItem).all() if i.fingerprint.startswith(prefix)),
                      key=lambda i: i.fingerprint)
    finally:
        s.close()


def _seed(h, fn):
    s = h.Factory()
    fn(s)
    s.commit()
    s.close()


def test_the_category_is_registered():
    assert inbox.INBOX_CATEGORY == "run_policy" and "run_policy" in INBOX_CATEGORIES


class TestAuditHits:
    def test_one_item_per_policy_per_day_not_per_hit(self, h):
        _seed(h, lambda s: [_decision(s) for _ in range(3)])
        assert _sweep(h) == 1
        (item,) = _items(h, "run_policy:audit_hits:")
        assert item.title == "Run policy 'kyc-first' in audit mode would have refused 3 step(s) today"
        assert item.category == "run_policy" and item.ai_system_id == SYSTEM and item.severity == "warning"
        assert item.fingerprint == f"run_policy:audit_hits:{SYSTEM}:kyc-first:2026-12-01"
        assert item.evidence["hits"] == 3 and item.evidence["day"] == "2026-12-01"
        assert item.evidence["runs"] == ["run-a"] and item.evidence["runs_total"] == 1
        assert {"label": "Open the run's timeline", "route": "/v1/admin/runs/run-a/events"} in item.evidence["links"]

    def test_the_item_names_the_newest_runs_and_counts_them_all(self, h):
        """The item links the 10 newest runs with a hit; it says how many
        runs there were, never ten as if they were all."""
        _seed(h, lambda s: [_decision(s, root=f"run-{i:02d}") for i in range(13)])
        _sweep(h)
        (item,) = _items(h, "run_policy:audit_hits:")
        assert len(item.evidence["runs"]) == inbox.RUNS_LISTED and item.evidence["runs_total"] == 13

    def test_the_count_is_kept_current(self, h):
        _seed(h, lambda s: _decision(s))
        _sweep(h)
        _seed(h, lambda s: [_decision(s, root="run-b") for _ in range(2)])
        assert _sweep(h) == 0
        (item,) = _items(h, "run_policy:audit_hits:")
        assert item.title.endswith("would have refused 3 step(s) today")
        assert item.evidence["hits"] == 3 and set(item.evidence["runs"]) == {"run-a", "run-b"}

    def test_an_unchanged_count_does_not_touch_the_item(self, h):
        _seed(h, lambda s: _decision(s))
        _sweep(h)
        before = _items(h, "run_policy:audit_hits:")[0].occurrence_count
        _sweep(h)
        _sweep(h)
        assert _items(h, "run_policy:audit_hits:")[0].occurrence_count == before

    def test_a_new_day_is_a_new_item_and_yesterday_is_finished(self, h):
        _seed(h, lambda s: _decision(s, at=NOW - timedelta(hours=1)))
        _sweep(h)
        # Two more hits late in the day, seen only after midnight.
        _seed(h, lambda s: [_decision(s, at=NOW + timedelta(hours=8)) for _ in range(2)])
        _seed(h, lambda s: _decision(s, at=NOW + timedelta(hours=10)))
        _sweep(h, now=NOW + timedelta(hours=10, minutes=5))
        days = {i.evidence["day"]: i.evidence["hits"] for i in _items(h, "run_policy:audit_hits:")}
        assert days == {"2026-12-01": 3, "2026-12-02": 1}

    @pytest.mark.parametrize(("mode", "verdict"), [("audit", "pass"), ("enforce", "deny"), ("enforce", "warn")])
    def test_a_pass_or_an_enforce_verdict_raises_nothing(self, h, mode, verdict):
        _seed(h, lambda s: _decision(s, policy="no-export", mode=mode, verdict=verdict))
        assert _sweep(h) == 0 and _items(h) == []

    @pytest.mark.parametrize("verdict", ["approval_required", "warn"])
    def test_every_non_pass_audit_verdict_is_a_hit(self, h, verdict):
        _seed(h, lambda s: _decision(s, verdict=verdict))
        _sweep(h)
        assert _items(h, "run_policy:audit_hits:")[0].evidence["hits"] == 1

    def test_older_days_are_not_read(self, h):
        _seed(h, lambda s: _decision(s, at=NOW - timedelta(days=3)))
        assert _sweep(h) == 0


class TestHistoryLimit:
    def test_eighty_percent_is_a_warning(self, h):
        _seed(h, lambda s: _run(s, "run-80", run_history_level=80, run_history_events=80_000))
        assert _sweep(h) == 1
        (item,) = _items(h, "run_policy:history_level:")
        assert item.severity == "warning"
        assert item.title == "Run run-80 of Loan screening has used 80 % of the run history limit (100000 events)"
        assert item.fingerprint == f"run_policy:history_level:{SYSTEM}:run-80:80"
        routes = {link.get("route") or link.get("href") for link in item.evidence["links"]}
        assert {"/v1/admin/runs/run-80/events", DOCS} <= routes

    def test_the_limit_is_critical(self, h):
        _seed(h, lambda s: _run(s, "run-100", run_history_level=100, run_history_events=100_000))
        _sweep(h)
        (item,) = _items(h, "run_policy:history_level:")
        assert item.severity == "critical"
        assert item.title == (
            "Run run-100 of Loan screening reached the run history limit; steps a run policy applies to "
            "are refused for this run"
        )

    def test_lost_rows_are_critical(self, h):
        _seed(h, lambda s: _run(s, "run-lost", run_history_incomplete=True))
        _sweep(h)
        (item,) = _items(h, "run_policy:history_incomplete:")
        assert item.severity == "critical"
        assert item.title == (
            "Rows of run run-lost's history were lost; steps a run policy applies to are refused for this run"
        )
        assert DOCS in {link.get("href") for link in item.evidence["links"]}

    def test_raised_once_per_run_and_level_even_after_it_is_resolved(self, h):
        _seed(h, lambda s: _run(s, "run-80", run_history_level=80))
        _sweep(h)
        s = h.Factory()
        item = s.query(AssuranceInboxItem).one()
        item.state = INBOX_STATE_RESOLVED
        item.resolved_at = NOW
        s.commit()
        s.close()
        assert _sweep(h) == 0 and _sweep(h) == 0
        assert len(_items(h)) == 1

    def test_a_run_at_level_zero_raises_nothing(self, h):
        _seed(h, lambda s: _run(s, "run-0"))
        assert _sweep(h) == 0

    @pytest.mark.parametrize(("seq", "level"), [(80_000, 80), (100_000, 100)])
    def test_an_open_run_is_read_from_its_history(self, h, seq, level):
        _seed(h, lambda s: _event(s, "run-open", seq))
        _sweep(h)
        (item,) = _items(h, "run_policy:history_level:")
        assert item.fingerprint.endswith(f":run-open:{level}")

    def test_the_open_run_and_its_ledger_row_raise_one_item(self, h):
        _seed(h, lambda s: _event(s, "run-x", 80_000))
        _sweep(h)
        _seed(h, lambda s: _run(s, "run-x", run_history_level=80, run_history_events=80_000))
        _sweep(h)
        assert len(_items(h, "run_policy:history_level:")) == 1
