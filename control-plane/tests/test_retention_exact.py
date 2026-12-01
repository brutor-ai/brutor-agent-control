# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Retention to the instant, and a partly pruned day's roll-up

What must hold:

  * the audit prune deletes every rolled-up row older than now - log_days,
    to the instant: the day the cut falls in is pruned in part;
  * it deletes only rows a roll-up has read; a row that landed late for a
    closed day is added to the day's roll-up first, then pruned;
  * a pruned day is marked (`pruned_before`, `pruned_rows`), and closing it
    again never aggregates what is left: its roll-up keeps the pruned part
    and only grows by rows that really arrived;
  * a prune that ran out of batch marks only what it reached;
  * the count alone cannot hide a prune: a row that appears behind the close
    (at a position the close passed) neither shrinks the roll-up nor is
    deleted unread;
  * a row that appears behind the close of a partly pruned day is folded into
    its roll-up (once, exactly, under the day's lock) and the day's
    `cost_rollup_day_held` finding is resolved: the day is then pruned;
  * a close reads only rows written `SETTLE` before it;
  * on Postgres, a prune and a close of the same day never interleave, in
    either order.
"""

from __future__ import annotations

import os
import threading
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from app.database.models.cost_rollup import CostRollupDay
from app.database.models.proxy_log import ProxyLog
from app.database.models.tenant import Tenant
from app.services import cost_rollup
from app.services.data_retention.sweeper import prune_log_rows, sweep_tenant
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.test_cost_rollup import TENANT, _at, _policy, db, h, priced, q, rollup, unpriced  # noqa: F401 - fixtures

DAY = date(2026, 10, 1)
CUT = _at(DAY, 6)                 # now - 30 days
NOW = CUT + timedelta(days=30)


def _record(db_, day=DAY) -> CostRollupDay:
    db_.expire_all()
    return db_.get(CostRollupDay, (TENANT, day))


def _left(db_):
    db_.expire_all()
    return sorted(r.timestamp.replace(tzinfo=timezone.utc) for r in db_.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT))


def _aware(moment):
    return moment.replace(tzinfo=timezone.utc) if moment is not None and moment.tzinfo is None else moment


@pytest.fixture(autouse=True)
def _the_audit_writers_have_written_everything(monkeypatch):
    """The cost day closes on the audit writers' watermark (read from the
    gateways' Redis). These tests are about the exact cut, not the
    watermark: it vouches for every row here."""
    monkeypatch.setattr(cost_rollup, "audit_written_through", lambda now: now)


_REAL_CLOSE = cost_rollup.close_day


def _close(db_, day=DAY, now=NOW):
    result = _REAL_CLOSE(db_, TENANT, day, now=now)
    db_.commit()
    return result


def test_the_cut_is_exact_to_the_instant(db):
    db.add_all([priced(_at(DAY, 5, 59)), priced(CUT), priced(_at(DAY, 6, 1)), priced(_at(DAY - timedelta(days=1), 23))])
    db.commit()
    result = sweep_tenant(db, db.get(Tenant, TENANT), _policy(30), now=NOW)
    assert result.logs_deleted == 2 and result.prune_blocked_by is None
    # The row at the cut itself is not older than it: it stays.
    assert _left(db) == [CUT, _at(DAY, 6, 1)]
    record = _record(db)
    assert (_aware(record.pruned_before), int(record.pruned_rows), int(record.row_count)) == (CUT, 1, 3)
    whole = _record(db, DAY - timedelta(days=1))
    assert (_aware(whole.pruned_before), int(whole.pruned_rows)) == (_at(DAY, 0), 1)


def test_a_partly_pruned_day_keeps_its_roll_up(db):
    db.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 2)), priced(_at(DAY, 9))])
    db.commit()
    sweep_tenant(db, db.get(Tenant, TENANT), _policy(30), now=NOW)
    assert _left(db) == [_at(DAY, 9)]
    before = rollup(db, DAY)
    assert before[("tool", "bureau_get_report", None)][0] == 3
    # Closing it again (a re-check, a re-close of any kind) keeps all three calls.
    assert _close(db).action == "unchanged"
    assert rollup(db, DAY) == before


def test_a_late_row_for_a_partly_pruned_day_is_added(db):
    db.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 9))])
    db.commit()
    sweep_tenant(db, db.get(Tenant, TENANT), _policy(30), now=NOW)
    db.add(priced(_at(DAY, 10), written=NOW + timedelta(hours=1)))
    db.commit()
    result = _close(db, now=NOW + timedelta(hours=2))
    assert (result.action, result.added_rows) == ("merged", 1)
    assert rollup(db, DAY)[("tool", "bureau_get_report", None)] == (3, 0, 0, q(0.3), 0)
    assert int(_record(db).pruned_rows) == 1


def test_a_late_row_before_the_cut_is_rolled_up_before_it_is_pruned(db):
    db.add(priced(_at(DAY, 1)))
    db.commit()
    _close(db)
    late = priced(_at(DAY, 2), written=NOW - timedelta(hours=1))   # landed after the close, before the cut is pruned
    db.add(late)
    db.commit()
    # The prune alone never deletes a row no roll-up has read.
    deleted, _, _ = prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert deleted == 1 and _left(db) == [_at(DAY, 2)]
    # The sweep adds it to the day's roll-up first, then prunes it.
    result = sweep_tenant(db, db.get(Tenant, TENANT), _policy(30), now=NOW)
    assert result.logs_deleted == 1 and _left(db) == []
    assert rollup(db, DAY)[("tool", "bureau_get_report", None)][0] == 2
    assert int(_record(db).pruned_rows) == 2


def test_a_prune_that_ran_out_of_batch_marks_what_it_reached(db):
    db.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 2)), priced(_at(DAY, 3))])
    db.commit()
    _close(db)
    deleted, _, _ = prune_log_rows(db, TENANT, CUT, batch=2)
    db.commit()
    record = _record(db)
    assert deleted == 2
    assert (_aware(record.pruned_before), int(record.pruned_rows)) == (_at(DAY, 2) + timedelta(microseconds=1), 2)
    deleted, _, _ = prune_log_rows(db, TENANT, CUT, batch=2)
    db.commit()
    record = _record(db)
    assert deleted == 1 and (_aware(record.pruned_before), int(record.pruned_rows)) == (CUT, 3)
    assert _close(db).action == "unchanged"
    assert rollup(db, DAY)[("tool", "bureau_get_report", None)][0] == 3


def _totals(db_, day=DAY):
    from app.database.models.cost_rollup import CostRollupDaily

    db_.expire_all()
    rows = db_.query(CostRollupDaily).filter(CostRollupDaily.tenant_id == TENANT, CostRollupDaily.day == day).all()
    return sum(int(r.calls) for r in rows), q(sum((Decimal(str(r.cost_usd)) for r in rows), Decimal(0)))


def test_a_row_that_appears_behind_the_close_neither_shrinks_nor_is_lost(db):
    db.add_all([priced(_at(DAY, 1), price=1.0), priced(_at(DAY, 9)), priced(_at(DAY, 10))])
    db.commit()
    _close(db)
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    record = _record(db)
    assert int(record.pruned_rows) == 1
    # A row written (its transaction started) before the last row the close
    # read, committed after the close, puts the count of rows at or before
    # that position back where it was; a row that really landed late comes
    # too. A count alone would take the day for intact and aggregate it again
    # from what is left, losing the pruned $1.
    behind = priced(_at(DAY, 3), written=_aware(record.source_max_created_at) - timedelta(seconds=1))
    late = priced(_at(DAY, 11), written=NOW + timedelta(hours=1))
    db.add_all([behind, late])
    db.commit()
    result = _close(db, now=NOW + timedelta(hours=2))
    assert (result.action, result.added_rows) == ("merged", 2)       # the unread row and the late one
    assert _totals(db) == (5, q(1.4))      # 1.0 pruned + 0.1 + 0.1 read, + 0.1 unread + 0.1 late; never 0.4
    # The row was read by that close, so the prune takes it too, and the
    # roll-up still holds all five calls.
    deleted, _, _ = prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert deleted == 1 and _at(DAY, 3) not in _left(db)
    assert _totals(db) == (5, q(1.4))


def _held_items(db_, day=None):
    from app.database.models.assurance_inbox import AssuranceInboxItem

    db_.expire_all()
    q_ = db_.query(AssuranceInboxItem).filter(AssuranceInboxItem.category == "cost_rollup")
    items = [i for i in q_.all() if (i.evidence or {}).get("finding") == cost_rollup.FINDING_DAY_HELD]
    return items if day is None else [i for i in items if i.evidence.get("day") == day.isoformat()]


def _intact_day_with_a_row_behind_the_close(db_):
    db_.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 9))])
    db_.commit()
    _close(db_)
    record = _record(db_)
    behind = priced(_at(DAY, 3), written=_aware(record.source_max_created_at) - timedelta(seconds=1))
    db_.add(behind)
    db_.commit()


@pytest.fixture()
def unrepairable(monkeypatch):
    """A day the prune cannot repair itself: its close changes nothing."""
    monkeypatch.setattr(cost_rollup, "close_day", lambda db_, tenant, day, now=None: cost_rollup.CloseResult(day, "unchanged", 0))


def test_a_held_day_raises_an_inbox_finding_per_tenant_and_day(db, unrepairable):
    _intact_day_with_a_row_behind_the_close(db)
    deleted, _, _ = prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert deleted == 0
    (item,) = _held_items(db)
    assert item.category == "cost_rollup" and item.severity == "warning" and item.state != "resolved"
    assert item.fingerprint == f"cost_rollup_day_held:{TENANT}:{DAY.isoformat()}"
    assert item.evidence["day"] == DAY.isoformat() and item.evidence["unread_rows"] == 1


def test_a_day_held_again_is_one_finding_and_each_day_has_its_own(db, unrepairable):
    _intact_day_with_a_row_behind_the_close(db)
    for _ in range(3):
        prune_log_rows(db, TENANT, CUT)
        db.commit()
    (item,) = _held_items(db)
    assert item.occurrence_count == 3
    other = DAY + timedelta(days=1)
    db.add_all([priced(_at(other, 1)), priced(_at(other, 9))])
    db.commit()
    _close(db, day=other, now=NOW + timedelta(days=1))
    behind = priced(_at(other, 3), written=_aware(_record(db, other).source_max_created_at) - timedelta(seconds=1))
    db.add(behind)
    db.commit()
    prune_log_rows(db, TENANT, NOW + timedelta(days=1), batch=100)
    db.commit()
    assert len(_held_items(db)) == 2 and len(_held_items(db, other)) == 1


def test_the_finding_is_resolved_when_the_day_closes_again(db, unrepairable):
    _intact_day_with_a_row_behind_the_close(db)
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert _held_items(db)[0].state != "resolved"
    assert _close(db, now=NOW + timedelta(hours=1)).action == "reclosed"
    (item,) = _held_items(db)
    assert item.state == "resolved" and item.disposition == "fixed"
    assert item.resolved_by == cost_rollup.FINDING_ACTOR and DAY.isoformat() in item.resolution_note
    # Held again later: a new finding, the resolved one stays as history.
    record = _record(db)
    db.add(priced(_at(DAY, 4), written=_aware(record.source_max_created_at) - timedelta(seconds=1)))
    db.commit()
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    states = sorted(i.state == "resolved" for i in _held_items(db))
    assert states == [False, True]


def test_a_prune_with_nothing_held_raises_nothing_and_resolves_a_stale_finding(db):
    db.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 9))])
    db.commit()
    _close(db)
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert _held_items(db) == []
    # A finding left open for a day that is no longer held is closed by the
    # next prune that looks at the day.
    cost_rollup.raise_finding(
        db, TENANT, cost_rollup.FINDING_DAY_HELD, "held", {"day": DAY.isoformat()}, key=DAY.isoformat(),
    )
    db.commit()
    assert _held_items(db)[0].state != "resolved"
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert _held_items(db)[0].state == "resolved"


def test_a_close_reads_only_rows_settled_before_it(db):
    db.add(priced(_at(DAY, 1), written=NOW - cost_rollup.SETTLE - timedelta(seconds=1)))
    db.add(priced(_at(DAY, 2), written=NOW - timedelta(seconds=30)))   # its writer may not have committed
    db.commit()
    result = _close(db)
    assert result.row_count == 1
    assert _close(db, now=NOW + cost_rollup.SETTLE).action in ("reclosed",)
    assert rollup(db, DAY)[("tool", "bureau_get_report", None)][0] == 2


def test_the_retention_cut_is_held_at_an_open_day_and_exact_otherwise(db):
    db.add(priced(_at(DAY, 1)))
    db.commit()
    allowed, blocked = cost_rollup.prunable_before(db, TENANT, CUT)
    assert (allowed, blocked) == (cost_rollup.day_start(DAY), DAY)
    _close(db)
    allowed, blocked = cost_rollup.prunable_before(db, TENANT, CUT)
    assert (allowed, blocked) == (CUT, None)


# --- an unread row on a partly pruned day --------------------------------------------

def _pruned_part(db_, day=DAY):
    """What retention deleted of the day, as the roll-up keeps it: (calls, cost) and the rows."""
    from app.database.models.cost_rollup import CostRollupPruned

    db_.expire_all()
    rows = db_.query(CostRollupPruned).filter(CostRollupPruned.tenant_id == TENANT, CostRollupPruned.day == day).all()
    return (
        sum(int(r.calls) for r in rows),
        q(sum((Decimal(str(r.cost_usd)) for r in rows), Decimal(0))),
    ), rows


def _partly_pruned_day_with_a_row_behind_the_close(db_, **over):
    db_.add_all([priced(_at(DAY, 1), price=1.0), priced(_at(DAY, 9)), priced(_at(DAY, 10))])
    db_.commit()
    _close(db_)
    prune_log_rows(db_, TENANT, CUT)
    db_.commit()
    record = _record(db_)
    assert int(record.pruned_rows) == 1
    behind = priced(_at(DAY, 3), written=_aware(record.source_max_created_at) - timedelta(seconds=1), **over)
    db_.add(behind)
    db_.commit()
    return behind


def test_the_prune_keeps_what_it_deleted_as_the_pruned_part_of_the_day(db):
    db.add_all([priced(_at(DAY, 1), price=1.0), priced(_at(DAY, 2)), priced(_at(DAY, 9))])
    db.commit()
    _close(db)
    prune_log_rows(db, TENANT, CUT, batch=1)
    db.commit()
    assert _pruned_part(db)[0] == (1, q(1.0))
    prune_log_rows(db, TENANT, CUT, batch=1)
    db.commit()
    (calls, cost), rows = _pruned_part(db)
    assert (calls, cost, int(_record(db).pruned_rows)) == (2, q(1.1), 2)
    assert len(rows) == 2                   # a row per grain (the two prices), added to, never a row per prune
    assert (cost, calls) == (q(1.1), 2)
    assert _totals(db) == (3, q(1.2))       # the roll-up itself did not move


def test_a_close_folds_an_unread_row_into_a_partly_pruned_day_once(db):
    _partly_pruned_day_with_a_row_behind_the_close(db)
    assert _totals(db) == (3, q(1.2))
    result = _close(db, now=NOW + timedelta(hours=1))
    assert (result.action, result.added_rows) == ("merged", 1)
    assert _totals(db) == (4, q(1.3))       # the $1 pruned part kept, the unread row added
    record = _record(db)
    assert int(record.row_count) == 4 and int(record.pruned_rows) == 1
    # Folded once: closing again, or again, changes nothing.
    for _ in range(3):
        assert _close(db, now=NOW + timedelta(hours=2)).action == "unchanged"
    assert _totals(db) == (4, q(1.3)) and int(_record(db).row_count) == 4


def test_the_fold_resolves_the_held_finding(db, unrepairable):
    _partly_pruned_day_with_a_row_behind_the_close(db)
    prune_log_rows(db, TENANT, CUT)         # the prune cannot repair it here: the day is held
    db.commit()
    assert [i.state for i in _held_items(db)] == ["open"] or _held_items(db)[0].state != "resolved"
    assert _close(db, now=NOW + timedelta(hours=1)).action == "merged"
    (item,) = _held_items(db)
    assert item.state == "resolved" and item.disposition == "fixed" and item.resolved_by == cost_rollup.FINDING_ACTOR
    assert _totals(db) == (4, q(1.3))


def test_the_prune_folds_what_it_finds_unread_and_prunes_the_day(db):
    _partly_pruned_day_with_a_row_behind_the_close(db)
    cost_rollup.raise_finding(
        db, TENANT, cost_rollup.FINDING_DAY_HELD, "held", {"day": DAY.isoformat()}, key=DAY.isoformat(),
    )
    db.commit()
    deleted, _, _ = prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert deleted == 1 and _left(db) == [_at(DAY, 9), _at(DAY, 10)]       # the unread row went, once read
    assert _totals(db) == (4, q(1.3))
    record = _record(db)
    assert (int(record.pruned_rows), int(record.row_count)) == (2, 4)
    (item,) = _held_items(db)
    assert item.state == "resolved"
    assert _pruned_part(db)[0] == (2, q(1.1))


def test_the_prune_repairs_an_intact_day_with_a_row_behind_the_close_and_prunes_it(db):
    _intact_day_with_a_row_behind_the_close(db)
    deleted, _, _ = prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert deleted == 2 and _left(db) == [_at(DAY, 9)]
    assert _held_items(db) == [] and _totals(db) == (3, q(0.3))
    assert (int(_record(db).pruned_rows), int(_record(db).row_count)) == (2, 3)


def test_several_unread_rows_of_several_grains_are_folded_exactly(db):
    behind = _partly_pruned_day_with_a_row_behind_the_close(db)
    position = _aware(_record(db).source_max_created_at) - timedelta(seconds=1)
    db.add_all([
        priced(_at(DAY, 4), written=position, item="bureau_lookup", price=0.25, gateway_user_id="u-9"),
        priced(_at(DAY, 5), written=position, item="bureau_lookup", price=0.25, gateway_user_id="u-9"),
        unpriced(_at(DAY, 2), written=position),
    ])
    db.commit()
    assert behind.id
    result = _close(db, now=NOW + timedelta(hours=1))
    assert (result.action, result.added_rows) == ("merged", 4)
    from app.database.models.cost_rollup import CostRollupDaily

    db.expire_all()
    per_item: dict = {}
    for r in db.query(CostRollupDaily).filter_by(tenant_id=TENANT, day=DAY):
        c, u, k = per_item.get(r.capability_name, (0, 0, Decimal(0)))
        per_item[r.capability_name] = (c + int(r.calls), u + int(r.unpriced_calls), k + Decimal(str(r.cost_usd)))
    assert per_item["bureau_get_report"] == (4, 0, q(1.3))          # $1 pruned, three read, the unread one
    assert per_item["bureau_lookup"] == (3, 1, q(0.5))              # two priced for u-9, one unpriced
    assert any(k[2] == "u-9" for k in rollup(db, DAY))
    assert int(_record(db).row_count) == 7 and _close(db, now=NOW + timedelta(hours=2)).action == "unchanged"


def test_a_rename_after_the_prune_does_not_double_count_the_fold(db):
    from app.database.models.mcp_server import MCPServer

    _partly_pruned_day_with_a_row_behind_the_close(db)
    db.get(MCPServer, "mcp-bureau").name = "Bureau (renamed)"
    db.commit()
    _close(db, now=NOW + timedelta(hours=1))
    assert _totals(db) == (4, q(1.3))
    names = {r.target_name for r in db.query(__import__("app.database.models.cost_rollup", fromlist=["x"]).CostRollupDaily)
             .filter_by(tenant_id=TENANT, day=DAY)}
    assert names <= {"Bureau", "Bureau (renamed)"}


def test_an_erased_subject_stays_erased_through_a_fold(db):
    db.add_all([priced(_at(DAY, 1), price=1.0, gateway_user_id="u-1"), priced(_at(DAY, 9)), priced(_at(DAY, 10))])
    db.commit()
    _close(db)
    prune_log_rows(db, TENANT, CUT)
    db.commit()
    assert any(k[2] == "u-1" for k in rollup(db, DAY))
    assert cost_rollup.erase_user(db, TENANT, "u-1") >= 1
    db.commit()
    _, pruned_rows = _pruned_part(db)
    assert all(r.user_id is None for r in pruned_rows)
    record = _record(db)
    db.add(priced(_at(DAY, 3), written=_aware(record.source_max_created_at) - timedelta(seconds=1)))
    db.commit()
    _close(db, now=NOW + timedelta(hours=1))
    assert not any(k[2] == "u-1" for k in rollup(db, DAY))
    assert _totals(db) == (4, q(1.3))


def test_the_pruned_part_follows_the_tenant_not_other_days_or_tenants(db):
    other = DAY + timedelta(days=1)
    db.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 9)), priced(_at(other, 1)), priced(_at(other, 9))])
    db.commit()
    _close(db)
    _close(db, day=other, now=NOW + timedelta(days=1))
    prune_log_rows(db, TENANT, _at(other, 6))
    db.commit()
    assert _pruned_part(db, DAY)[0][0] == 2 and _pruned_part(db, other)[0][0] == 1


# --- the race, on Postgres ------------------------------------------------------------

def _pg():
    return pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres (BRUTOR_PG_TESTS=1)")


@pytest.fixture()
def pg():
    for url in throwaway_pg_database("pc_p6fx_retention"):
        harness = build_admin_harness([], logger_name="test-retention-exact", database_url=url)
        s = harness.Factory()
        if s.get(Tenant, TENANT) is None:
            s.add(Tenant(id=TENANT, name=TENANT))
        from app.database.models.mcp_server import MCPServer

        s.add(MCPServer(id="mcp-bureau", tenant_id=TENANT, name="Bureau", base_url="http://bureau",
                        mcp_endpoint_path="/mcp", auth_type="none"))
        s.add_all([priced(_at(DAY, 1)), priced(_at(DAY, 2)), priced(_at(DAY, 9))])
        s.commit()
        cost_rollup.close_day(s, TENANT, DAY, now=NOW)
        s.commit()
        s.close()
        yield harness
        harness.close()


@_pg()
def test_a_close_waits_for_a_prune_and_keeps_the_pruned_part(pg):
    pruner = pg.Factory()
    deleted, _, _ = prune_log_rows(pruner, TENANT, CUT)       # holds the day's lock, not committed
    assert deleted == 2
    closer = pg.Factory()
    # A late row so the close has something to do.
    closer.add(priced(_at(DAY, 10), written=NOW + timedelta(hours=1)))
    closer.commit()
    out = {}

    def close():
        out["r"] = cost_rollup.close_day(closer, TENANT, DAY, now=NOW + timedelta(hours=2))
        closer.commit()

    t = threading.Thread(target=close)
    t.start()
    time.sleep(1.0)
    assert t.is_alive(), "the close did not wait for the prune"
    pruner.commit()
    pruner.close()
    t.join(30)
    assert out["r"].action == "merged"
    check = pg.Factory()
    try:
        assert rollup(check, DAY)[("tool", "bureau_get_report", None)][0] == 4
    finally:
        check.close()
        closer.close()


@_pg()
def test_a_prune_waits_for_a_close_and_deletes_only_what_it_read(pg):
    writer = pg.Factory()
    writer.add(priced(_at(DAY, 3), written=NOW + timedelta(hours=1)))   # late, before the cut
    writer.commit()
    writer.close()
    closer = pg.Factory()
    cost_rollup.close_day(closer, TENANT, DAY, now=NOW + timedelta(hours=2))   # holds the lock, merging the late row
    out = {}
    pruner = pg.Factory()

    def prune():
        out["n"] = prune_log_rows(pruner, TENANT, CUT)[0]
        pruner.commit()

    t = threading.Thread(target=prune)
    t.start()
    time.sleep(1.0)
    assert t.is_alive(), "the prune did not wait for the close"
    closer.commit()
    closer.close()
    t.join(30)
    pruner.close()
    assert out["n"] == 3   # the late row was read by the close the prune waited for
    check = pg.Factory()
    try:
        assert rollup(check, DAY)[("tool", "bureau_get_report", None)][0] == 4
        record = check.get(CostRollupDay, (TENANT, DAY))
        assert (int(record.pruned_rows), _aware(record.pruned_before)) == (3, CUT)
    finally:
        check.close()


@pytest.fixture()
def pg_unread(pg):
    s = pg.Factory()
    try:
        prune_log_rows(s, TENANT, CUT)       # hr1, hr2 gone: the day is partly pruned
        s.commit()
        record = s.get(CostRollupDay, (TENANT, DAY))
        s.add(priced(_at(DAY, 3), written=_aware(record.source_max_created_at) - timedelta(seconds=1)))
        s.commit()
    finally:
        s.close()
    return pg


def _settled(pg_):
    check = pg_.Factory()
    try:
        calls, cost = _totals(check)
        record = check.get(CostRollupDay, (TENANT, DAY))
        left = _left(check)
        part, _rows = _pruned_part(check)
        # Every row is counted once: pruned + left read; the roll-up is the pruned part and the rest.
        assert (int(record.row_count), int(record.pruned_rows)) == (4, 3) and left == [_at(DAY, 9)]
        assert (calls, cost) == (4, q(0.4)) and part == (3, q(0.3))
        assert _held_items(check) == [] or all(i.state == "resolved" for i in _held_items(check))
    finally:
        check.close()


@_pg()
def test_a_prune_and_a_close_racing_over_an_unread_row_fold_it_once(pg_unread):
    pruner = pg_unread.Factory()
    deleted, _, _ = prune_log_rows(pruner, TENANT, CUT)     # folds the unread row, prunes it; holds the lock
    assert deleted == 1
    closer = pg_unread.Factory()
    out = {}

    def close():
        out["r"] = cost_rollup.close_day(closer, TENANT, DAY, now=NOW + timedelta(hours=2))
        closer.commit()

    t = threading.Thread(target=close)
    t.start()
    time.sleep(1.0)
    assert t.is_alive(), "the close did not wait for the prune"
    pruner.commit()
    pruner.close()
    t.join(30)
    closer.close()
    assert out["r"].action == "unchanged"
    _settled(pg_unread)


@_pg()
def test_a_close_and_a_prune_racing_over_an_unread_row_fold_it_once(pg_unread):
    closer = pg_unread.Factory()
    assert cost_rollup.close_day(closer, TENANT, DAY, now=NOW + timedelta(hours=2)).action == "merged"
    pruner = pg_unread.Factory()
    out = {}

    def prune():
        out["n"] = prune_log_rows(pruner, TENANT, CUT)[0]
        pruner.commit()

    t = threading.Thread(target=prune)
    t.start()
    time.sleep(1.0)
    assert t.is_alive(), "the prune did not wait for the close"
    closer.commit()
    closer.close()
    t.join(30)
    pruner.close()
    assert out["n"] == 1
    _settled(pg_unread)


@_pg()
def test_two_closes_racing_over_an_unread_row_fold_it_once(pg_unread):
    results = []

    def close():
        s = pg_unread.Factory()
        try:
            results.append(cost_rollup.close_day(s, TENANT, DAY, now=NOW + timedelta(hours=2)).action)
            s.commit()
        finally:
            s.close()

    threads = [threading.Thread(target=close) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sorted(results) == ["merged", "unchanged", "unchanged", "unchanged"]
    check = pg_unread.Factory()
    try:
        assert _totals(check) == (4, q(0.4)) and int(check.get(CostRollupDay, (TENANT, DAY)).row_count) == 4
    finally:
        check.close()
    pruner = pg_unread.Factory()
    prune_log_rows(pruner, TENANT, CUT)
    pruner.commit()
    pruner.close()
    _settled(pg_unread)


# --- the list price through the roll-up and the FOCUS export ------------------------

def test_the_focus_export_has_a_row_per_list_price(db):
    from app.services.cost_metrics_service import CostMetricsService

    def eur(at, usd, rate):
        return priced(at, price=usd, tool_list_currency="EUR", tool_list_price=Decimal("0.37"),
                      tool_fx_rate=Decimal(rate))

    db.add_all([
        eur(_at(DAY, 9), 0.400451, "1.0823"), eur(_at(DAY, 10), 0.400451, "1.0823"),
        eur(_at(DAY, 15), 0.407, "1.1"),                    # the rate changed in the afternoon
        priced(_at(DAY, 16), price=0.4),                    # a USD-declared tool on the same server
    ])
    db.commit()
    window = dict(start=_at(DAY, 0), end=_at(DAY + timedelta(days=1), 0))
    svc = CostMetricsService()
    live = sorted((r["x_ListCurrency"], r["x_ListUnitPrice"], r["x_FxRate"], r["ConsumedQuantity"], r["BilledCost"])
                  for r in svc.focus_rows(db, tenant_id=TENANT, period_hours=0, **window) if r["x_PriceKind"])
    assert live == [("EUR", "0.37", "1.0823", 2, pytest.approx(0.800902)), ("EUR", "0.37", "1.1", 1, pytest.approx(0.407)),
                    ("USD", "0.4", "1", 1, pytest.approx(0.4))]
    assert all(r["BillingCurrency"] == "USD" for r in svc.focus_rows(db, tenant_id=TENANT, period_hours=0, **window))
    # Closed, the day reads the same from the roll-up.
    _close(db)
    closed = sorted((r["x_ListCurrency"], r["x_ListUnitPrice"], r["x_FxRate"], r["ConsumedQuantity"], r["BilledCost"])
                    for r in svc.focus_rows(db, tenant_id=TENANT, period_hours=0, **window) if r["x_PriceKind"])
    assert closed == live
