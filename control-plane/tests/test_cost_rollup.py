# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The daily cost roll-up of the audit log

What it must hold:

  * a closed day's roll-up is the aggregate of its audit rows: model rows at
    their model cost and tokens, priced rows at their declared price, a
    failed call (a non-2xx, no answer, an error under a 200) counted as
    failed and still charged, a waived call counted and failed but not
    charged, an unpriced call counted as unpriced; a refused row (no price
    kind, no model cost) not at all;
  * closing a day again with nothing new changes nothing;
  * a day closes once it ended 15 minutes ago and the audit writers'
    watermark (the lowest live replica's) is past its end, in order; a day a
    lagging replica still holds rows of, or whose watermark cannot be read,
    stays open; a replica gone drops out when its lease ends;
  * a row that lands for an intact closed day closes it again from scratch;
  * a day whose rows were pruned is never aggregated again from what is
    left: rows that land later are ADDED to its roll-up, which never
    shrinks;
  * the audit prune honours the retention period to the instant, and
    removes only rows a roll-up has read; a day that cannot be rolled up
    holds it back and is raised as `cost_rollup_blocks_prune` (the exact cut,
    the pruned marker and the race with a close are
    `tests/test_retention_exact.py`);
  * an erased subject's rows lose their user, merged into the same grain;
  * a day open 48 hours after it ended raises `cost_rollup_lagging`, a
    closed day that changed raises `cost_rollup_reclosed`.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import uuid
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.cost_rollup import CostRollupDaily, CostRollupDay
from app.database.models.mcp_server import MCPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.tenant import Tenant
from app.services import cost_rollup
from app.services.data_retention.sweeper import gated_log_cutoff, sweep_tenant
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

TENANT = "t1"
DAY = date(2026, 11, 10)
NOW = datetime(2026, 11, 12, 6, 0, tzinfo=timezone.utc)


@pytest.fixture()
def h():
    """SQLite, or a throwaway Postgres database with BRUTOR_PG_TESTS=1."""
    for url in throwaway_pg_database("pc_p6k_a_rollup"):
        harness = build_admin_harness([], logger_name="test-cost-rollup", database_url=url)
        yield harness
        harness.close()


@pytest.fixture()
def db(h):
    s = h.Factory()
    if s.get(Tenant, TENANT) is None:
        s.add(Tenant(id=TENANT, name=TENANT))
    s.add(MCPServer(id="mcp-bureau", tenant_id=TENANT, name="Bureau", base_url="http://bureau",
                    mcp_endpoint_path="/mcp", auth_type="none"))
    s.commit()
    yield s
    s.close()


_seq = iter(range(1, 10**9))


def _at(day: date, hour: int = 12, minute: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=timezone.utc)


def _row(*, at: datetime, written: datetime | None = None, **over) -> ProxyLog:
    v = dict(
        id=f"plog-{next(_seq):06d}-{uuid.uuid4().hex[:6]}",
        tenant_id=TENANT,
        proxy_type="mcp",
        end_user_session_id="sess-1",
        http_method="POST",
        endpoint="/v1/proxy/mcp/mcp-bureau",
        success=True,
        http_status_code=200,
        timestamp=at,
        created_at=written or at,
        resource_group_id="g-screening",
    )
    v.update(over)
    return ProxyLog(**v)


def model(at, cost=0.02, tokens=100, **over):
    return _row(at=at, proxy_type="llm", llm_provider="openai", llm_model_used="gpt-5.2",
                llm_estimated_cost_usd=cost, llm_total_tokens=tokens, **over)


def priced(at, price=0.1, item="bureau_get_report", kind="tool", **over):
    return _row(at=at, server_id="mcp-bureau", mcp_method="tools/call", mcp_capability_name=item,
                priced_kind=kind, tool_cost_usd=Decimal(str(price)),
                **{"tool_list_currency": "USD", "tool_list_price": Decimal(str(price)), "tool_fx_rate": Decimal(1),
                   **over})


def unpriced(at, item="bureau_lookup", **over):
    return _row(at=at, server_id="mcp-bureau", mcp_method="tools/call", mcp_capability_name=item,
                priced_kind="tool", tool_unpriced=True, **over)


def waived(at, item="bureau_get_report", **over):
    return _row(at=at, server_id="mcp-bureau", mcp_method="tools/call", mcp_capability_name=item,
                priced_kind="tool", tool_charge_waived=True, success=False,
                **{"tool_list_currency": "USD", "tool_list_price": Decimal("0.1"), "tool_fx_rate": Decimal(1),
                   **over})


def refused(at, **over):
    return _row(at=at, server_id="mcp-bureau", mcp_method="tools/call",
                mcp_capability_name="bureau_get_report", http_status_code=429, success=False, **over)


def rollup(db, day=DAY):
    out = {}
    for r in db.query(CostRollupDaily).filter(CostRollupDaily.tenant_id == TENANT, CostRollupDaily.day == day):
        out[(r.cost_kind, r.capability_name or r.model_name, r.user_id)] = (
            int(r.calls), int(r.failed_calls), int(r.unpriced_calls),
            Decimal(str(r.cost_usd)).quantize(Decimal("0.00000001")), int(r.total_tokens),
        )
    return out


def q(x):
    return Decimal(str(x)).quantize(Decimal("0.00000001"))


# --- the aggregate ---------------------------------------------------------

def test_a_closed_day_is_the_aggregate_of_its_audit_rows(db):
    db.add_all([
        model(_at(DAY, 9)),
        model(_at(DAY, 10), cost=0.03, tokens=50, http_status_code=500, success=False),
        priced(_at(DAY, 11)),
        priced(_at(DAY, 11, 5), http_status_code=500, success=False),      # failed, charged
        priced(_at(DAY, 11, 6), http_status_code=None, success=False),     # timeout after dispatch
        priced(_at(DAY, 11, 7), success=False),                            # an error under a 200
        unpriced(_at(DAY, 12)),
        waived(_at(DAY, 13)),
        refused(_at(DAY, 14)),                                             # not a cost row
        priced(_at(DAY + timedelta(days=1), 1)),                           # another day
    ])
    db.commit()
    result = cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    assert result.action == "closed"
    assert rollup(db) == {
        ("model", "gpt-5.2", None): (2, 1, 0, q(0.05), 150),
        ("tool", "bureau_get_report", None): (5, 4, 0, q(0.4), 0),
        ("tool", "bureau_lookup", None): (1, 0, 1, q(0), 0),
    }
    day = db.get(CostRollupDay, (TENANT, DAY))
    assert day.row_count == 9  # every audit row of the day, the refused one too
    target = db.query(CostRollupDaily).filter(CostRollupDaily.cost_kind == "tool").first()
    assert (target.target_id, target.target_name, target.group_id) == ("mcp-bureau", "Bureau", "g-screening")


def test_closing_a_day_again_with_nothing_new_changes_nothing(db):
    db.add_all([model(_at(DAY)), priced(_at(DAY))])
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    before = rollup(db)
    again = cost_rollup.close_day(db, TENANT, DAY, now=NOW + timedelta(hours=1))
    db.commit()
    assert again.action == "unchanged"
    assert rollup(db) == before


def test_every_price_kind_is_its_own_cost_kind(db):
    for kind in ("tool", "resource", "prompt", "skill", "a2a_task"):
        db.add(priced(_at(DAY), kind=kind, item=f"item-{kind}"))
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    assert {k[0] for k in rollup(db)} == {"tool", "resource", "prompt", "skill", "a2a_task"}


def test_the_live_aggregate_and_the_roll_up_are_the_same_rows(db):
    db.add_all([model(_at(DAY)), priced(_at(DAY)), unpriced(_at(DAY)), waived(_at(DAY))])
    db.commit()
    start = cost_rollup.day_start(DAY)
    live = sorted((r.grain, r.calls, r.failed_calls, r.unpriced_calls, q(r.cost_usd), r.total_tokens)
                  for r in cost_rollup.live_rows(db, TENANT, start, start + timedelta(days=1)))
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    stored = sorted((r.grain, r.calls, r.failed_calls, r.unpriced_calls, q(r.cost_usd), r.total_tokens)
                    for r in cost_rollup.stored_rows(db, TENANT, [DAY]))
    assert live == stored


# --- when a day closes -----------------------------------------------------

def test_a_day_closes_after_it_ended_and_every_row_of_it_is_written(db):
    db.add_all([priced(_at(DAY)), priced(_at(DAY + timedelta(days=1)))])
    db.commit()
    just_before = cost_rollup.day_start(DAY) + timedelta(days=1, minutes=14)
    tick = cost_rollup.close_due_days(db, TENANT, now=just_before, written=lambda now: now)
    assert tick.closed == [] and tick.open_day == DAY

    after = cost_rollup.day_start(DAY) + timedelta(days=1, minutes=15)
    tick = cost_rollup.close_due_days(db, TENANT, now=after, written=lambda now: now)
    # The day under way is not due, so it is not an open day either.
    assert tick.closed == [DAY] and tick.open_day is None


def test_a_day_stays_open_while_its_watermark_cannot_be_read(db):
    db.add(priced(_at(DAY)))
    db.commit()
    tick = cost_rollup.close_due_days(db, TENANT, now=NOW, written=lambda now: None)
    assert tick.closed == [] and tick.open_day == DAY
    assert not cost_rollup.is_closed(db, TENANT, DAY)


def test_days_close_in_order_skipping_days_without_rows(db):
    days = [DAY - timedelta(days=5), DAY - timedelta(days=2), DAY]
    db.add_all([priced(_at(d)) for d in days])
    db.commit()
    tick = cost_rollup.close_due_days(db, TENANT, now=NOW, written=lambda now: now)
    assert tick.closed == days


def test_a_day_open_two_days_after_it_ended_raises_lagging(db):
    db.add(priced(_at(DAY)))
    db.commit()
    late = cost_rollup.day_start(DAY) + timedelta(days=3, hours=1)
    tick = cost_rollup.run_tenant(db, TENANT, now=late, written=lambda now: None)
    assert tick.lagging
    item = db.query(AssuranceInboxItem).filter(AssuranceInboxItem.category == "cost_rollup").one()
    assert item.fingerprint == f"cost_rollup_lagging:{TENANT}" and item.severity == "warning"


# --- late rows -------------------------------------------------------------

def test_a_late_row_for_an_intact_closed_day_closes_it_again(db):
    db.add(priced(_at(DAY)))
    db.commit()
    cost_rollup.run_tenant(db, TENANT, now=NOW, written=lambda now: now)
    db.add(priced(_at(DAY, 20), written=NOW + timedelta(minutes=5)))
    db.commit()
    tick = cost_rollup.run_tenant(db, TENANT, now=NOW + timedelta(minutes=10), written=lambda now: now)
    assert tick.reclosed == [DAY]
    assert rollup(db)[("tool", "bureau_get_report", None)][:4] == (2, 0, 0, q(0.2))
    assert db.get(CostRollupDay, (TENANT, DAY)).row_count == 2
    assert db.query(AssuranceInboxItem).filter(
        AssuranceInboxItem.fingerprint == f"cost_rollup_reclosed:{TENANT}").count() == 1


def test_a_row_written_out_of_order_still_closes_an_intact_day_again(db):
    # Committed after the day closed, but stamped before its last row.
    db.add_all([priced(_at(DAY, 9)), priced(_at(DAY, 10))])
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    db.add(priced(_at(DAY, 11), written=_at(DAY, 9, 30)))
    db.commit()
    result = cost_rollup.close_day(db, TENANT, DAY, now=NOW + timedelta(hours=1))
    db.commit()
    assert result.action == "reclosed"
    assert rollup(db)[("tool", "bureau_get_report", None)][0] == 3


def test_closing_a_pruned_day_again_never_shrinks_its_roll_up(db):
    db.add_all([priced(_at(DAY, h)) for h in (8, 9, 10)])
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    before = rollup(db)
    # The day's audit rows are pruned.
    db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).delete()
    db.commit()
    result = cost_rollup.close_day(db, TENANT, DAY, now=NOW + timedelta(days=1))
    db.commit()
    assert result.action == "unchanged"
    assert rollup(db) == before
    assert db.get(CostRollupDay, (TENANT, DAY)).row_count == 3


def test_a_late_row_for_a_pruned_day_is_added_to_its_roll_up(db):
    db.add_all([priced(_at(DAY, h)) for h in (8, 9, 10)] + [model(_at(DAY, 8))])
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).delete()
    db.commit()
    db.add_all([
        priced(_at(DAY, 23), written=NOW + timedelta(days=2)),
        unpriced(_at(DAY, 23), written=NOW + timedelta(days=2)),
    ])
    db.commit()
    result = cost_rollup.close_day(db, TENANT, DAY, now=NOW + timedelta(days=2, hours=1))
    db.commit()
    assert result.action == "merged" and result.added_rows == 2
    got = rollup(db)
    assert got[("tool", "bureau_get_report", None)][:4] == (4, 0, 0, q(0.4))
    assert got[("tool", "bureau_lookup", None)][:3] == (1, 0, 1)
    assert got[("model", "gpt-5.2", None)][0] == 1  # the pruned model row's figure stays
    assert db.get(CostRollupDay, (TENANT, DAY)).row_count == 6
    # And again with nothing new: unchanged.
    assert cost_rollup.close_day(db, TENANT, DAY, now=NOW + timedelta(days=3)).action == "unchanged"


# --- the prune waits -------------------------------------------------------

def _policy(log_days):
    return DataRetentionPolicy(log_days=log_days)


def test_the_prune_cuts_at_the_instant_and_only_rolled_up_rows(db, monkeypatch):
    monkeypatch.setattr(cost_rollup, "audit_written_through", lambda now: now)
    db.add_all([priced(_at(DAY, 23)), priced(_at(DAY + timedelta(days=1), 1)),
                priced(_at(DAY + timedelta(days=1), 9))])
    db.commit()
    tenant = db.get(Tenant, TENANT)
    # The cutoff falls inside DAY + 1 at 06:00: its 01:00 row goes, its 09:00 row stays.
    now = _at(DAY + timedelta(days=1), 6) + timedelta(days=30)
    result = sweep_tenant(db, tenant, _policy(30), now=now)
    assert result.logs_deleted == 2
    assert cost_rollup.is_closed(db, TENANT, DAY) and cost_rollup.is_closed(db, TENANT, DAY + timedelta(days=1))
    left = db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).all()
    assert [r.timestamp.replace(tzinfo=timezone.utc) for r in left] == [_at(DAY + timedelta(days=1), 9)]


def test_a_day_that_cannot_be_rolled_up_holds_the_prune_back(db):
    old = DAY - timedelta(days=40)
    db.add_all([priced(_at(old)), priced(_at(old + timedelta(days=1)))])
    db.commit()
    tenant = db.get(Tenant, TENANT)
    result_holder = type("R", (), {"prune_blocked_by": None})()
    allowed = gated_log_cutoff(
        db, tenant, NOW - timedelta(days=30), now=NOW, result=result_holder,
        written=lambda now: None,
    )
    assert allowed == cost_rollup.day_start(old)
    assert result_holder.prune_blocked_by == old.isoformat()
    item = db.query(AssuranceInboxItem).filter(AssuranceInboxItem.category == "cost_rollup").one()
    assert item.fingerprint == f"cost_rollup_blocks_prune:{TENANT}"
    assert db.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).count() == 2


def test_an_unclosed_day_behind_closed_ones_holds_the_prune(db):
    # A row lands for a day that had none when later days closed.
    first, second = DAY - timedelta(days=40), DAY - timedelta(days=38)
    db.add(priced(_at(second)))
    db.commit()
    cost_rollup.close_due_days(db, TENANT, now=NOW, written=lambda now: now)
    db.add(priced(_at(first)))
    db.commit()
    allowed, blocked = cost_rollup.prunable_before(db, TENANT, NOW - timedelta(days=30))
    assert blocked == first and allowed == cost_rollup.day_start(first)


# --- erasure -----------------------------------------------------------------

def test_an_erased_user_is_merged_into_the_same_grain_without_a_user(db):
    db.add_all([
        priced(_at(DAY), gateway_user_id="7"),
        priced(_at(DAY), gateway_user_id="7"),
        priced(_at(DAY)),
    ])
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    assert rollup(db)[("tool", "bureau_get_report", "7")][0] == 2
    assert cost_rollup.erase_user(db, TENANT, "7") == 1
    db.commit()
    assert rollup(db) == {("tool", "bureau_get_report", None): (3, 0, 0, q(0.3), 0)}


def test_an_erased_audit_row_carries_no_user_into_a_roll_up(db):
    db.add(priced(_at(DAY), gateway_user_id="7", erased_at=NOW))
    db.commit()
    cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    db.commit()
    assert set(rollup(db)) == {("tool", "bureau_get_report", None)}


# --- the inbox never stops a close ------------------------------------------

def _failing_resolve(self, db, item, **kwargs):
    """A statement of the inbox's that the database refuses: on Postgres it
    aborts the transaction it runs in."""
    from sqlalchemy import text

    db.execute(text("SELECT * FROM cost_rollup_no_such_table"))


def test_a_failing_inbox_resolve_leaves_the_close_and_its_transaction_intact(h, db, monkeypatch):
    from app.services.assurance_inbox import AssuranceInboxService

    db.add_all([priced(_at(DAY, 9)), priced(_at(DAY, 10))])
    db.commit()
    cost_rollup.raise_finding(
        db, TENANT, cost_rollup.FINDING_DAY_HELD, "held", {"day": DAY.isoformat()}, key=DAY.isoformat(),
    )
    db.commit()
    monkeypatch.setattr(AssuranceInboxService, "resolve", _failing_resolve)

    result = cost_rollup.close_day(db, TENANT, DAY, now=NOW)
    # The caller's transaction is still usable after the inbox failed in it ...
    from sqlalchemy import text

    assert db.execute(text("SELECT 1")).scalar() == 1
    db.add(priced(_at(DAY, 11), written=NOW + timedelta(minutes=5)))
    db.commit()
    assert result.action == "closed"

    # ... and everything the close wrote is durable, read in a fresh session.
    fresh = h.Factory()
    try:
        record = fresh.get(CostRollupDay, (TENANT, DAY))
        assert record is not None and record.row_count == 2
        assert rollup(fresh)[("tool", "bureau_get_report", None)][:4] == (2, 0, 0, q(0.2))
        assert fresh.query(ProxyLog).filter(ProxyLog.tenant_id == TENANT).count() == 3
        held = [i for i in fresh.query(AssuranceInboxItem).filter(AssuranceInboxItem.tenant_id == TENANT)
                if (i.evidence or {}).get("finding") == cost_rollup.FINDING_DAY_HELD]
        # The finding the inbox could not resolve stays open, for the next close.
        assert len(held) == 1 and held[0].state != "resolved"
    finally:
        fresh.close()


def test_a_day_stays_open_while_a_replica_holds_a_row_of_it(db):
    db.add(priced(_at(DAY)))
    db.commit()
    end = cost_rollup.day_start(DAY) + timedelta(days=1)
    # A replica still holds a row from 23:59 of the day.
    lagging = end - timedelta(minutes=1)
    tick = cost_rollup.close_due_days(db, TENANT, now=NOW, written=lambda now: lagging)
    assert tick.closed == [] and tick.open_day == DAY
    # Exactly the end of the day: every row of it is written.
    tick = cost_rollup.close_due_days(db, TENANT, now=NOW, written=lambda now: end)
    assert tick.closed == [DAY]


class FakeRedis:
    """The three reads the watermark takes, over dicts; `on_llen` runs between
    the two watermark reads (a replica acting while the control reads)."""

    def __init__(self, keys=None, lists=None, on_llen=None):
        self.keys = dict(keys or {})
        self.lists = dict(lists or {})
        self.on_llen = on_llen

    def scan_iter(self, match, count):
        prefix = match.rstrip("*")
        return [k for k in self.keys if k.startswith(prefix)]

    def mget(self, keys):
        return [self.keys.get(k) for k in keys]

    def llen(self, key):
        if self.on_llen is not None:
            self.on_llen(self)
            self.on_llen = None
        return self.lists.get(key, 0)


def _ms(moment: datetime) -> bytes:
    return str(int(moment.timestamp() * 1000)).encode()


def test_the_watermark_is_the_lowest_live_replicas_never_later_than_now():
    p = cost_rollup.WATERMARK_PREFIX
    early, late = NOW - timedelta(hours=3), NOW - timedelta(hours=1)
    client = FakeRedis({p + "a": _ms(late), p + "b": _ms(early), "other": b"1"})
    assert cost_rollup.written_through(client, NOW) == early
    client = FakeRedis({p + "a": _ms(NOW + timedelta(hours=1))})
    assert cost_rollup.written_through(client, NOW) == NOW


def test_no_live_replica_means_none_is_writing():
    assert cost_rollup.written_through(FakeRedis(), NOW) == NOW


def test_rows_on_the_shared_spool_vouch_for_nothing():
    for key in cost_rollup.AUDIT_SPOOL_KEYS:
        assert cost_rollup.written_through(FakeRedis(lists={key: 3}), NOW) is None


def test_a_replica_that_takes_rows_from_the_spool_while_it_is_read_holds_the_day():
    # Rows were on the spool; a replica pinned its watermark (the epoch) and
    # took them all between the control's first read and its spool read.
    p = cost_rollup.WATERMARK_PREFIX

    def take(r):
        r.keys[p + "taker"] = b"0"

    client = FakeRedis({p + "taker": _ms(NOW)}, on_llen=take)
    through = cost_rollup.written_through(client, NOW)
    assert through is not None and not cost_rollup._past(through, DAY)


def test_an_unparseable_watermark_keeps_days_open(monkeypatch):
    class Client(FakeRedis):
        def close(self):
            pass

    bad = Client({cost_rollup.WATERMARK_PREFIX + "a": b"not-a-number"})
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:6379/0")
    monkeypatch.setattr("app.services.redis_client.sync_from_url", lambda url, **kw: bad)
    assert cost_rollup.audit_written_through(NOW) is None


def test_without_redis_the_watermark_cannot_be_read(monkeypatch):
    monkeypatch.delenv("REDIS_URL", raising=False)
    assert cost_rollup.audit_written_through(NOW) is None


def test_an_unreachable_redis_keeps_days_open(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    assert cost_rollup.audit_written_through(NOW) is None


def test_a_cost_row_takes_no_name_from_another_tenants_skill(db):
    """The audit log names the skill by a text without a foreign key."""
    from app.database.models.agent_skill import AgentSkill

    if db.get(Tenant, "t-other") is None:
        db.add(Tenant(id="t-other", name="t-other", display_name="Other", primary_contact_email="a@other.example"))
        db.flush()
    db.add(AgentSkill(id="skill-other", tenant_id="t-other", name="secret-skill", description="x",
                      skill_md_content="# x", skill_md_hash="h"))
    at = _at(date(2026, 3, 3))
    db.add(priced(at, kind="skill", skill_id="skill-other"))
    db.commit()
    rows = cost_rollup.live_rows(db, TENANT, at - timedelta(hours=1), at + timedelta(hours=1))
    assert [(r.target_id, r.target_name) for r in rows] == [("skill-other", None)]
