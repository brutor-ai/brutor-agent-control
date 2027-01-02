# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The daily cost roll-up of the audit log.

Every governed cost figure (Mission Control's cost breakdown, series and
monthly figures, the FOCUS export) is read from the audit log, so it counts
the same calls at the same prices as the run ledger: a dispatched priced call
whatever the upstream answered, a failed model call at its cost. Audit rows
are pruned by retention, so a closed UTC day is rolled up into
`cost_rollup_daily` first and the prune waits for it.

# One aggregate, two readers

`aggregate(...)` is the one SQL statement that turns audit rows into cost
rows. `close_day` stores its result for a day; the cost views run the very
same statement live over the days that are not closed yet. The two cannot
count differently because there is only one of them.

A row is a cost row when it carries a model cost (`llm_estimated_cost_usd`,
cost kind `model`) or a price kind (`priced_kind`: a dispatched priceable
call). Per grain (cost kind, model provider and name, target and item,
resource group, user) and day:

* `calls`: the rows;
* `failed_calls`: rows whose answer was not a success: a status outside
  2xx, no status at all (a timeout or a transport failure after dispatch),
  a row the gateway marked unsuccessful (a JSON-RPC or MCP tool error under
  a 200), and every waived row (a price charged only on success, not
  charged because the answer was an error);
* `unpriced_calls`: dispatched priceable calls with no declared price;
* `cost_usd`: the model cost, or the declared price (a waived row adds
  nothing: it was not charged);
* `total_tokens`: model rows only.

A row whose subject was erased carries no user in the roll-up (its
pseudonymous id stays on the audit row, and is not repeated here).

# When a day closes

`close_due_days` closes day D once D + 1 00:15 UTC has passed and every audit
row of D the gateways accepted is in the database: the audit writers'
watermark is past the end of D.

Each gateway replica publishes its watermark in Redis
(`brutor:audit_watermark:{replica}`, with a lease of three publish
intervals): the time before which every audit row it holds (in memory, or in
its local spill) is in Postgres. A row a replica hands to the shared Redis
spool leaves its custody, so the spool is read too. The cluster's watermark
(`written_through`) is the lowest live replica's, read on either side of the
spool: rows on the spool, an unreadable Redis or no Redis configured leave
every day open; no live replica at all means none is writing, and the
present is the watermark. A replica that stops publishing drops out when
its lease ends.

Days close in order; a day that cannot close yet stays open and is retried
on the next tick. A day still open 48 hours after it ended raises
`cost_rollup_lagging`.

# A row that lands for a closed day

`recheck_closed_days` looks at the last seven closed days. A day whose audit
rows are all still there (nothing was pruned) is closed again from scratch
when its rows changed. A day whose rows were (partly) pruned is never
aggregated again from what is left: the rows that arrived after the day was
closed (after its last row in writer order, `created_at` then `id`) are
added to its roll-up, so a pruned day's figures only ever grow by what
really arrived. Either way the day raises `cost_rollup_reclosed`.

# Retention, to the instant

The audit prune honours the retention period exactly: it deletes the rows
older than `now - log_days`, whatever the hour, so the day the cut falls in
is pruned in part. It deletes only rows a roll-up has read (at or before the
day's last row read, in writer order) of a day that is closed, under the
day's lock (`lock_day`, the lock `close_day` takes), and records on the
day what it pruned (`pruned_before`, `pruned_rows`). A day with that marker
is never aggregated again from what is left alone; a row that lands for it later
is added to its roll-up (`fold_late_rows` does that before a prune, for
days older than the seven re-checked). Closing and pruning one day never
interleave, so a close can neither read a half-pruned day as whole nor
lose a row the prune deleted.

The prune adds every slice it deletes, rolled up from the very rows it
deletes, to the day's pruned part (`cost_rollup_pruned_daily`, the day's grain
again). That is what makes an unread row exact to fold: a row that appears
behind the close of a partly pruned day (at a position the close passed, its
insert having outlived `SETTLE`) cannot be told from the rows read, so the
day is rebuilt as its pruned part plus the rows that are there, under the
day's lock. Every row read before stays, the unread row comes in, none counts
twice, and doing it again changes nothing. The close does this when it finds
rows at or before the position it read that it did not read (a count above
what it read and the prune took), and so does the prune, before it deletes
anything of the day; a day that holds no pruned row is simply closed again from
scratch. The day's `cost_rollup_day_held` finding is resolved by it. Only a day
that close could not repair is held back by the prune, with one finding per
tenant and day (evidence: the day and the unread rows), resolved when the day
is closed again or a later prune finds it read.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import (
    Numeric,
    and_,
    case,
    cast,
    delete,
    func,
    literal,
    null,
    or_,
    select,
    text,
    tuple_,
    union_all,
)
from sqlalchemy.orm import Session

from app.constants.pricing import COST_KIND_MODEL, PRICE_KIND_SKILL
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.cost_rollup import GRAIN_COLUMNS, CostRollupDaily, CostRollupDay, CostRollupPruned
from app.database.models.mcp_server import MCPServer
from app.database.models.proxy_log import ProxyLog

log = logging.getLogger("brutor.cost-rollup")

#: A day closes once this long after it ended has passed.
CLOSE_GRACE = timedelta(minutes=15)
#: A day open this long after it ended is reported as lagging.
LAGGING_AFTER = timedelta(hours=48)
#: How far back closed days are re-checked for rows that landed late.
RECHECK_DAYS = 7
#: A close reads only rows written at least this long before it. A row is
#: stamped `created_at` when its insert's transaction starts and is seen
#: when that transaction commits; reading only rows written before this
#: horizon (far longer than any audit insert's transaction) means no row can
#: still appear at a writer position a close has already passed, so "after
#: the last row read" is exactly "not read yet". Later rows are read by the
#: next close.
SETTLE = timedelta(minutes=5)

#: The assurance inbox category and fingerprints of the roll-up's findings.
INBOX_CATEGORY = "cost_rollup"
FINDING_LAGGING = "cost_rollup_lagging"
FINDING_RECLOSED = "cost_rollup_reclosed"
FINDING_BLOCKS_PRUNE = "cost_rollup_blocks_prune"
#: A closed day the prune holds back because audit rows it never read sit at
#: positions the close passed. One finding per tenant and day; resolved when
#: the day is closed again (or found read in full).
FINDING_DAY_HELD = "cost_rollup_day_held"
#: Who resolves a finding the roll-up closes itself.
FINDING_ACTOR = "system:cost_rollup"

#: The measures of a cost row, in the order the aggregate answers them.
MEASURES = ("calls", "failed_calls", "unpriced_calls", "cost_usd", "total_tokens")
#: The grain without tenant and day.
GRAIN = tuple(c for c in GRAIN_COLUMNS if c not in ("tenant_id", "day"))


# ---------------------------------------------------------------------------
# Days
# ---------------------------------------------------------------------------

def day_start(day: date) -> datetime:
    return datetime.combine(day, time(0), tzinfo=timezone.utc)


def day_of(moment: datetime) -> date:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).date()


def closable(day: date, now: datetime) -> bool:
    """Whether `day` has ended long enough ago to be closed."""
    return now >= day_start(day) + timedelta(days=1) + CLOSE_GRACE


def _day_label(dialect: str, column):
    """The UTC day of a timestamp, as `YYYY-MM-DD` text, in either dialect."""
    if dialect == "postgresql":
        return func.to_char(func.timezone("UTC", column), "YYYY-MM-DD")
    return func.strftime("%Y-%m-%d", column)


def _as_date(value: Any) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    return date.fromisoformat(str(value)[:10])


# ---------------------------------------------------------------------------
# The one aggregate
# ---------------------------------------------------------------------------

def failed_expr():
    """A dispatched call whose answer was not a success (see the module note)."""
    pl = ProxyLog
    return or_(
        pl.tool_charge_waived.is_(True),
        pl.success.isnot(True),
        pl.http_status_code.is_(None),
        pl.http_status_code < 200,
        pl.http_status_code >= 300,
    )


def aggregate(
    dialect: str,
    tenant_id: str,
    start: Optional[datetime],
    end: Optional[datetime],
    *,
    group_ids: Optional[Sequence[str]] = None,
    after: Optional[Tuple[datetime, str]] = None,
    until: Optional[Tuple[datetime, str]] = None,
    written_by: Optional[datetime] = None,
    only_ids: Optional[Sequence[str]] = None,
):
    """The cost rows of one tenant's audit rows in [`start`, `end`), per UTC
    day and grain. `after` / `until` bound the rows by writer order
    (`created_at`, `id`): only rows written after / up to that position;
    `written_by`: only rows written at or before that instant; `only_ids`:
    only those rows (the rows a prune is about to delete).

    Columns: `day` (text `YYYY-MM-DD`), the grain (`GRAIN`), the measures
    (`MEASURES`)."""
    pl = ProxyLog
    where = [pl.tenant_id == tenant_id]
    if start is not None:
        where.append(pl.timestamp >= start)
    if end is not None:
        where.append(pl.timestamp < end)
    if group_ids:
        where.append(pl.resource_group_id.in_(list(group_ids)))
    if after is not None:
        where.append(tuple_(pl.created_at, pl.id) > tuple_(literal(after[0]), literal(after[1])))
    if until is not None:
        where.append(tuple_(pl.created_at, pl.id) <= tuple_(literal(until[0]), literal(until[1])))
    if written_by is not None:
        where.append(pl.created_at <= written_by)
    if only_ids is not None:
        where.append(pl.id.in_(list(only_ids)))

    day = _day_label(dialect, pl.timestamp).label("day")
    failed = func.coalesce(func.sum(case((failed_expr(), 1), else_=0)), 0)
    # An erased subject's rows carry no user here.
    user = case((pl.erased_at.isnot(None), null()), else_=pl.gateway_user_id)
    model_name = func.coalesce(pl.llm_model_used, pl.llm_model_requested)

    model = (
        select(
            day,
            literal(COST_KIND_MODEL).label("cost_kind"),
            pl.llm_provider.label("provider"),
            model_name.label("model_name"),
            cast(null(), pl.server_id.type).label("target_id"),
            cast(null(), MCPServer.name.type).label("target_name"),
            cast(null(), pl.mcp_capability_name.type).label("capability_name"),
            pl.resource_group_id.label("group_id"),
            user.label("user_id"),
            cast(null(), pl.tool_list_currency.type).label("list_currency"),
            cast(null(), pl.tool_list_price.type).label("list_unit_price"),
            cast(null(), pl.tool_fx_rate.type).label("fx_rate"),
            func.count().label("calls"),
            failed.label("failed_calls"),
            literal(0).label("unpriced_calls"),
            # Each model cost read as an exact decimal before it is summed,
            # as the run ledger sums it.
            func.coalesce(func.sum(cast(pl.llm_estimated_cost_usd, Numeric)), 0).label("cost_usd"),
            func.coalesce(func.sum(func.coalesce(pl.llm_total_tokens, 0)), 0).label("total_tokens"),
        )
        .where(*where, pl.llm_estimated_cost_usd.isnot(None), pl.priced_kind.is_(None))
        .group_by(day, pl.llm_provider, model_name, pl.resource_group_id, user)
    )

    # The target of a priced call: the skill for a skill invocation, else the
    # server (an MCP server, or the agent card of an A2A task).
    target_id = case(
        (pl.priced_kind == PRICE_KIND_SKILL, func.coalesce(pl.skill_id, pl.server_id)),
        else_=pl.server_id,
    )
    target_name = func.coalesce(MCPServer.name, AgentSkill.name, AgentCard.name)
    priced = (
        select(
            day,
            pl.priced_kind.label("cost_kind"),
            cast(null(), pl.llm_provider.type).label("provider"),
            cast(null(), pl.llm_model_used.type).label("model_name"),
            target_id.label("target_id"),
            target_name.label("target_name"),
            pl.mcp_capability_name.label("capability_name"),
            pl.resource_group_id.label("group_id"),
            user.label("user_id"),
            pl.tool_list_currency.label("list_currency"),
            pl.tool_list_price.label("list_unit_price"),
            pl.tool_fx_rate.label("fx_rate"),
            func.count().label("calls"),
            failed.label("failed_calls"),
            func.coalesce(func.sum(case((pl.tool_unpriced.is_(True), 1), else_=0)), 0).label("unpriced_calls"),
            func.coalesce(func.sum(cast(pl.tool_cost_usd, Numeric)), 0).label("cost_usd"),
            literal(0).label("total_tokens"),
        )
        .select_from(pl)
        .outerjoin(
            MCPServer,
            and_(MCPServer.id == target_id, MCPServer.tenant_id == pl.tenant_id,
                 pl.priced_kind.in_(("tool", "resource", "prompt"))),
        )
        .outerjoin(
            AgentSkill,
            and_(AgentSkill.id == target_id, AgentSkill.tenant_id == pl.tenant_id, pl.priced_kind == PRICE_KIND_SKILL),
        )
        .outerjoin(
            AgentCard,
            and_(AgentCard.id == target_id, AgentCard.tenant_id == pl.tenant_id,
                 pl.priced_kind == "a2a_task"),
        )
        .where(*where, pl.priced_kind.isnot(None))
        .group_by(day, pl.priced_kind, target_id, target_name, pl.mcp_capability_name,
                  pl.resource_group_id, user, pl.tool_list_currency, pl.tool_list_price,
                  pl.tool_fx_rate)
    )
    return union_all(model, priced)


@dataclass
class CostRow:
    """One cost row: a day and grain with its measures."""

    day: date
    cost_kind: str
    provider: Optional[str] = None
    model_name: Optional[str] = None
    target_id: Optional[str] = None
    target_name: Optional[str] = None
    capability_name: Optional[str] = None
    group_id: Optional[str] = None
    user_id: Optional[str] = None
    list_currency: Optional[str] = None
    list_unit_price: Optional[Decimal] = None
    fx_rate: Optional[Decimal] = None
    calls: int = 0
    failed_calls: int = 0
    unpriced_calls: int = 0
    cost_usd: Decimal = Decimal(0)
    total_tokens: int = 0

    @property
    def grain(self) -> Tuple[Any, ...]:
        return tuple(getattr(self, c) for c in GRAIN)

    def add(self, other: "CostRow") -> None:
        self.calls += other.calls
        self.failed_calls += other.failed_calls
        self.unpriced_calls += other.unpriced_calls
        self.cost_usd += other.cost_usd
        self.total_tokens += other.total_tokens


def _decimal(value: Any) -> Optional[Decimal]:
    """An exact decimal at its shortest (so the same price read from either
    dialect or either table is the same grain), or None."""
    if value is None:
        return None
    return Decimal(str(value)).normalize()


def _row(mapping: Any) -> CostRow:
    m = dict(mapping)
    return CostRow(
        day=_as_date(m["day"]),
        cost_kind=m["cost_kind"],
        provider=m["provider"],
        model_name=m["model_name"],
        target_id=m["target_id"],
        target_name=m["target_name"],
        capability_name=m["capability_name"],
        group_id=m["group_id"],
        user_id=None if m["user_id"] is None else str(m["user_id"]),
        list_currency=m["list_currency"],
        list_unit_price=_decimal(m["list_unit_price"]),
        fx_rate=_decimal(m["fx_rate"]),
        calls=int(m["calls"] or 0),
        failed_calls=int(m["failed_calls"] or 0),
        unpriced_calls=int(m["unpriced_calls"] or 0),
        cost_usd=Decimal(str(m["cost_usd"] or 0)),
        total_tokens=int(m["total_tokens"] or 0),
    )


def live_rows(
    db: Session,
    tenant_id: str,
    start: Optional[datetime],
    end: Optional[datetime],
    *,
    group_ids: Optional[Sequence[str]] = None,
    after: Optional[Tuple[datetime, str]] = None,
    until: Optional[Tuple[datetime, str]] = None,
    written_by: Optional[datetime] = None,
    only_ids: Optional[Sequence[str]] = None,
) -> List[CostRow]:
    """The aggregate, run live over the audit log."""
    stmt = aggregate(
        db.get_bind().dialect.name, tenant_id, start, end,
        group_ids=group_ids, after=after, until=until, written_by=written_by, only_ids=only_ids,
    )
    return [_row(r) for r in db.execute(stmt).mappings()]


def stored_rows(
    db: Session, tenant_id: str, days: Iterable[date], *, group_ids: Optional[Sequence[str]] = None,
    model=CostRollupDaily,
) -> List[CostRow]:
    """The roll-up's rows of closed `days` (`model`: the day's roll-up, or the
    part of it retention deleted)."""
    days = sorted(set(days))
    if not days:
        return []
    q = db.query(model).filter(
        model.tenant_id == tenant_id,
        model.day >= days[0],
        model.day <= days[-1],
    )
    if group_ids:
        q = q.filter(model.group_id.in_(list(group_ids)))
    wanted = set(days)
    out = []
    for r in q.all():
        d = _as_date(r.day)
        if d not in wanted:
            continue
        out.append(CostRow(
            day=d, cost_kind=r.cost_kind, provider=r.provider, model_name=r.model_name,
            target_id=r.target_id, target_name=r.target_name, capability_name=r.capability_name,
            group_id=r.group_id, user_id=r.user_id, list_currency=r.list_currency,
            list_unit_price=_decimal(r.list_unit_price), fx_rate=_decimal(r.fx_rate),
            calls=int(r.calls), failed_calls=int(r.failed_calls),
            unpriced_calls=int(r.unpriced_calls), cost_usd=Decimal(str(r.cost_usd)),
            total_tokens=int(r.total_tokens),
        ))
    return out


# ---------------------------------------------------------------------------
# Closing a day
# ---------------------------------------------------------------------------

def lock_day(db: Session, tenant_id: str, day: date) -> None:
    """Serialise closers and the prune of one tenant's day, to the end of the transaction."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
            {"k": f"cost_rollup:{tenant_id}:{day.isoformat()}"},
        )


def _day_rows(db: Session, tenant_id: str, day: date):
    start = day_start(day)
    return (ProxyLog.tenant_id == tenant_id, ProxyLog.timestamp >= start,
            ProxyLog.timestamp < start + timedelta(days=1))


def _day_count(
    db: Session, tenant_id: str, day: date, *, after: Optional[Tuple[datetime, str]] = None,
    upto: Optional[Tuple[datetime, str]] = None, written_by: Optional[datetime] = None,
) -> int:
    q = select(func.count()).select_from(ProxyLog).where(*_day_rows(db, tenant_id, day))
    if after is not None:
        q = q.where(tuple_(ProxyLog.created_at, ProxyLog.id) > tuple_(literal(after[0]), literal(after[1])))
    if upto is not None:
        q = q.where(tuple_(ProxyLog.created_at, ProxyLog.id) <= tuple_(literal(upto[0]), literal(upto[1])))
    if written_by is not None:
        q = q.where(ProxyLog.created_at <= written_by)
    return int(db.execute(q).scalar() or 0)


def _day_last(db: Session, tenant_id: str, day: date, *, written_by: Optional[datetime] = None
              ) -> Optional[Tuple[datetime, str]]:
    q = select(ProxyLog.created_at, ProxyLog.id).where(*_day_rows(db, tenant_id, day))
    if written_by is not None:
        q = q.where(ProxyLog.created_at <= written_by)
    row = db.execute(q.order_by(ProxyLog.created_at.desc(), ProxyLog.id.desc()).limit(1)).first()
    return (row[0], row[1]) if row else None


def _store(db: Session, tenant_id: str, rows: Iterable[CostRow], model=CostRollupDaily) -> None:
    for r in rows:
        db.add(model(
            tenant_id=tenant_id, day=r.day, cost_kind=r.cost_kind, provider=r.provider,
            model_name=r.model_name, target_id=r.target_id, target_name=r.target_name,
            capability_name=r.capability_name, group_id=r.group_id, user_id=r.user_id,
            list_currency=r.list_currency, list_unit_price=r.list_unit_price, fx_rate=r.fx_rate,
            calls=r.calls, failed_calls=r.failed_calls, unpriced_calls=r.unpriced_calls,
            cost_usd=r.cost_usd, total_tokens=r.total_tokens,
        ))


def _merge(rows: Iterable[CostRow]) -> List[CostRow]:
    by: Dict[Tuple[Any, ...], CostRow] = {}
    for r in rows:
        key = (r.day,) + r.grain
        if key in by:
            by[key].add(r)
        else:
            by[key] = CostRow(**{**r.__dict__})
    return list(by.values())


@dataclass
class CloseResult:
    day: date
    action: str            # "closed", "reclosed", "merged", "unchanged"
    row_count: int
    added_rows: int = 0


def close_day(db: Session, tenant_id: str, day: date, *, now: Optional[datetime] = None) -> CloseResult:
    """Roll one UTC day of one tenant up, in the caller's transaction.

    A day not closed yet is aggregated whole. A closed day is closed again
    from scratch only while every row it read is still there; a day that
    lost rows (pruned) only gains the rows written after it closed. Closing
    a day twice with nothing new changes nothing. Only rows written at
    least `SETTLE` before `now` are read."""
    now = now or datetime.now(timezone.utc)
    lock_day(db, tenant_id, day)
    start = day_start(day)
    end = start + timedelta(days=1)
    horizon = now - SETTLE
    # Read after the lock: a prune that held it has committed its marker.
    record = db.get(CostRollupDay, (tenant_id, day), populate_existing=True)
    last = _day_last(db, tenant_id, day, written_by=horizon)
    total = _day_count(db, tenant_id, day, written_by=horizon)

    if record is not None:
        recorded = (record.source_max_created_at, record.source_max_id) if record.source_max_id else None
        newer = (
            _day_count(db, tenant_id, day, after=recorded, written_by=horizon) if recorded else total
        )
        still_there = total - newer
        pruned = int(record.pruned_rows or 0)
        if pruned > 0 or still_there < record.row_count:
            # Rows the roll-up read are gone (retention marked what it
            # pruned; a count short of what was read says the same): never
            # aggregate what is left on its own.
            unread = still_there - (int(record.row_count) - pruned) if pruned > 0 else 0
            if unread > 0:
                # Rows at positions the close passed that it never read (their
                # insert outlived the settle horizon): the day is its pruned
                # part plus every row there is now, each counted once.
                _rebuild_pruned_day(db, tenant_id, day, record, horizon=horizon, now=now, last=last, total=total)
                added = unread + newer
                log.warning(
                    "cost roll-up: tenant %s day %s had pruned rows; %d unread and %d later rows folded into its roll-up",
                    tenant_id, day, unread, newer,
                )
                return CloseResult(day, "merged", int(record.row_count), added)
            # Only the rows written after the day closed are added.
            if newer == 0:
                return CloseResult(day, "unchanged", int(record.row_count))
            added = _merge(live_rows(db, tenant_id, start, end, after=recorded, written_by=horizon))
            _add_into(db, tenant_id, day, added)
            record.row_count = int(record.row_count) + newer
            record.source_max_created_at, record.source_max_id = last
            record.closed_at = now
            db.flush()
            log.warning(
                "cost roll-up: tenant %s day %s had pruned rows; %d later rows added to its roll-up",
                tenant_id, day, newer,
            )
            return CloseResult(day, "merged", int(record.row_count), newer)
        if total == record.row_count and newer == 0:
            return CloseResult(day, "unchanged", total)

    rows = _merge(live_rows(db, tenant_id, start, end, written_by=horizon))
    db.execute(
        delete(CostRollupDaily)
        .where(CostRollupDaily.tenant_id == tenant_id, CostRollupDaily.day == day)
        .execution_options(synchronize_session=False)
    )
    _store(db, tenant_id, rows)
    if record is None:
        record = CostRollupDay(tenant_id=tenant_id, day=day)
        db.add(record)
        action = "closed"
    else:
        action = "reclosed"
    record.closed_at = now
    record.row_count = total
    record.source_max_created_at, record.source_max_id = last if last else (None, None)
    db.flush()
    # The day was read again in full: a hold on it is over.
    resolve_finding(
        db, tenant_id, FINDING_DAY_HELD, day.isoformat(),
        f"The cost roll-up of {day.isoformat()} was closed again and read every audit row.",
    )
    return CloseResult(day, action, total)


def _rebuild_pruned_day(
    db: Session, tenant_id: str, day: date, record: CostRollupDay, *, horizon: datetime, now: datetime,
    last: Optional[Tuple[datetime, str]], total: int,
) -> None:
    """Fold into the roll-up of a partly pruned day every row it never read.

    The day's roll-up is the part retention deleted (`cost_rollup_pruned_daily`,
    kept exactly by the prune from the rows it deleted) plus the rows that are
    there now, read by the same aggregate: the unread rows come in, every row
    read before stays, none is counted twice, and running it again changes
    nothing. The caller holds the day's lock; the row count and the position
    read move to what is now read, and the day's `cost_rollup_day_held`
    finding is resolved."""
    start = day_start(day)
    rows = _merge([
        *stored_rows(db, tenant_id, [day], model=CostRollupPruned),
        *live_rows(db, tenant_id, start, start + timedelta(days=1), written_by=horizon),
    ])
    db.execute(
        delete(CostRollupDaily)
        .where(CostRollupDaily.tenant_id == tenant_id, CostRollupDaily.day == day)
        .execution_options(synchronize_session=False)
    )
    _store(db, tenant_id, rows)
    record.row_count = int(record.pruned_rows or 0) + total
    if last is not None:
        recorded = (_as_aware(record.source_max_created_at), record.source_max_id)
        if not record.source_max_id or (_as_aware(last[0]), last[1]) > recorded:
            record.source_max_created_at, record.source_max_id = last
    record.closed_at = now
    db.flush()
    resolve_finding(
        db, tenant_id, FINDING_DAY_HELD, day.isoformat(),
        f"The cost roll-up of {day.isoformat()} read the audit rows it had missed.",
    )


def _grain_filter(model, tenant_id: str, day: date, grain: Tuple[Any, ...]):
    conds = [model.tenant_id == tenant_id, model.day == day]
    for column, value in zip(GRAIN, grain):
        col = getattr(model, column)
        conds.append(col.is_(None) if value is None else col == value)
    return conds


def _add_into(db: Session, tenant_id: str, day: date, rows: Iterable[CostRow], model=CostRollupDaily) -> None:
    for r in rows:
        existing = db.query(model).filter(*_grain_filter(model, tenant_id, day, r.grain)).first()
        if existing is None:
            _store(db, tenant_id, [r], model)
            continue
        existing.calls = int(existing.calls) + r.calls
        existing.failed_calls = int(existing.failed_calls) + r.failed_calls
        existing.unpriced_calls = int(existing.unpriced_calls) + r.unpriced_calls
        existing.cost_usd = Decimal(str(existing.cost_usd)) + r.cost_usd
        existing.total_tokens = int(existing.total_tokens) + r.total_tokens
    db.flush()


# ---------------------------------------------------------------------------
# Which days close, and the prune's question
# ---------------------------------------------------------------------------

def is_closed(db: Session, tenant_id: str, day: date) -> bool:
    return db.get(CostRollupDay, (tenant_id, day)) is not None


def _latest_closed(db: Session, tenant_id: str) -> Optional[date]:
    value = db.query(func.max(CostRollupDay.day)).filter(CostRollupDay.tenant_id == tenant_id).scalar()
    return _as_date(value) if value is not None else None


def _next_day_with_rows(db: Session, tenant_id: str, since: Optional[date], before: date) -> Optional[date]:
    q = select(func.min(ProxyLog.timestamp)).where(
        ProxyLog.tenant_id == tenant_id, ProxyLog.timestamp < day_start(before)
    )
    if since is not None:
        q = q.where(ProxyLog.timestamp >= day_start(since))
    first = db.execute(q).scalar()
    return day_of(first) if first is not None else None


def _earliest_open_day(db: Session, tenant_id: str, before: date) -> Optional[date]:
    """The earliest day before `before` with audit rows and no roll-up.

    One indexed lookup per gap between runs of closed days: a day found
    closed skips the whole run of consecutive closed days it is in."""
    closed = {
        _as_date(d) for (d,) in db.query(CostRollupDay.day).filter(
            CostRollupDay.tenant_id == tenant_id, CostRollupDay.day < before,
        ).all()
    }
    since: Optional[date] = None
    while True:
        day = _next_day_with_rows(db, tenant_id, since, before)
        if day is None:
            return None
        if day not in closed:
            return day
        while day in closed:
            day += timedelta(days=1)
        since = day


#: The time before which every audit row the gateways accepted is in the
#: database (`now` for an argument), or None when that cannot be said.
WrittenThrough = Callable[[datetime], Optional[datetime]]

#: The key prefix of the gateway replicas' audit watermarks.
WATERMARK_PREFIX = "brutor:audit_watermark:"

#: The gateway's shared audit spool lists (rows, and stamped batches).
AUDIT_SPOOL_KEYS = ("brutor:spool:proxy_logs", "brutor:spool:proxy_logs:stamped")


def _lowest_watermark(client) -> Optional[int]:
    keys = list(client.scan_iter(match=WATERMARK_PREFIX + "*", count=512))
    if not keys:
        return None
    # A key that lapsed between the scan and the read is a replica gone.
    values = [int(v) for v in client.mget(keys) if v is not None]
    return min(values) if values else None


def written_through(client, now: datetime) -> Optional[datetime]:
    """The cluster's audit watermark on `client` (a Redis client), never later
    than `now`; None while the shared spool holds rows.

    The watermarks are read before and after the spool: a row a replica
    hands to the spool after the spool was read was still in that replica's
    custody at the first read, and a row a replica takes from the spool
    before it was read is under that replica's pin (it publishes the epoch
    before it takes anything) by the second."""
    first = _lowest_watermark(client)
    if any(int(client.llen(key) or 0) for key in AUDIT_SPOOL_KEYS):
        return None
    second = _lowest_watermark(client)
    seen = [v for v in (first, second) if v is not None]
    if not seen:
        return now
    return min(now, datetime.fromtimestamp(min(seen) / 1000, tz=timezone.utc))


def audit_written_through(now: datetime) -> Optional[datetime]:
    """`written_through` on the gateways' Redis (`REDIS_URL`). None, and every
    day stays open, without a Redis configured or when it cannot be read: the
    control plane then cannot tell which audit rows are still on their way."""
    from app.env_vars import REDIS_URL

    url = REDIS_URL.exact()
    if not url:
        log.warning(
            "cost roll-up: REDIS_URL is not set, so the audit writers' watermark cannot be read; "
            "days stay open"
        )
        return None
    try:
        from app.services.redis_client import sync_from_url

        client = sync_from_url(url, socket_timeout=2, socket_connect_timeout=2)
        try:
            return written_through(client, now)
        finally:
            client.close()
    except Exception:  # noqa: BLE001 - an unreadable watermark vouches for nothing
        log.warning("cost roll-up: the audit writers' watermark cannot be read; days stay open",
                    exc_info=True)
        return None


def _past(through: Optional[datetime], day: date) -> bool:
    """Every audit row of `day` is in the database."""
    return through is not None and through >= day_start(day) + timedelta(days=1)


@dataclass
class TenantTick:
    tenant_id: str
    closed: List[date] = field(default_factory=list)
    reclosed: List[date] = field(default_factory=list)
    open_day: Optional[date] = None
    lagging: bool = False


def close_due_days(
    db: Session,
    tenant_id: str,
    *,
    now: Optional[datetime] = None,
    until: Optional[date] = None,
    written: Optional[WrittenThrough] = None,
    max_days: int = 400,
) -> TenantTick:
    """Close, in order, every day of `tenant_id` with audit rows that may
    close (before `until`, when given), committing per day. Stops at the
    first day that may not close yet."""
    now = now or datetime.now(timezone.utc)
    check = written or audit_written_through
    out = TenantTick(tenant_id)
    horizon = day_of(now)
    if until is not None:
        horizon = min(horizon, until)
    through: Optional[datetime] = None
    read = False
    for _ in range(max_days):
        day = _earliest_open_day(db, tenant_id, horizon)
        if day is None:
            break
        if not closable(day, now):
            out.open_day = day
            break
        if not read:
            through, read = check(now), True
        if not _past(through, day):
            out.open_day = day
            break
        close_day(db, tenant_id, day, now=now)
        db.commit()
        out.closed.append(day)
    if out.open_day is not None and now - (day_start(out.open_day) + timedelta(days=1)) > LAGGING_AFTER:
        out.lagging = True
    return out


def recheck_closed_days(db: Session, tenant_id: str, *, now: Optional[datetime] = None) -> List[CloseResult]:
    """Close again every closed day of the last seven whose audit rows changed."""
    now = now or datetime.now(timezone.utc)
    since = day_of(now) - timedelta(days=RECHECK_DAYS)
    out: List[CloseResult] = []
    for record in (
        db.query(CostRollupDay)
        .filter(CostRollupDay.tenant_id == tenant_id, CostRollupDay.day >= since)
        .order_by(CostRollupDay.day)
        .all()
    ):
        day = _as_date(record.day)
        result = close_day(db, tenant_id, day, now=now)
        db.commit()
        if result.action != "unchanged":
            out.append(result)
    return out


def prunable_before(db: Session, tenant_id: str, cutoff: datetime) -> Tuple[datetime, Optional[date]]:
    """How far the audit prune may go for `cutoff`: to the instant, while
    every day with rows up to the one the cut falls in is rolled up, else to
    the start of the first day that is not. Answers (the prune's cutoff, the
    day that held it back or None)."""
    blocked = _earliest_open_day(db, tenant_id, day_of(cutoff) + timedelta(days=1))
    if blocked is None:
        return cutoff, None
    return min(cutoff, day_start(blocked)), blocked


def fold_late_rows(db: Session, tenant_id: str, before: datetime, *, now: Optional[datetime] = None) -> List[CloseResult]:
    """Add to its roll-up every row that landed for a closed day after the
    day closed, for each closed day before `before` that still has audit
    rows, committing per day: the prune deletes only rows a roll-up has
    read, and a late row of a day older than the seven re-checked would
    otherwise wait forever."""
    now = now or datetime.now(timezone.utc)
    out: List[CloseResult] = []
    since: Optional[date] = None
    limit = day_of(before) + timedelta(days=1)
    while True:
        day = _next_day_with_rows(db, tenant_id, since, limit)
        if day is None:
            break
        since = day + timedelta(days=1)
        record = db.get(CostRollupDay, (tenant_id, day))
        if record is None:
            break  # an open day: the prune stops before it
        recorded = (record.source_max_created_at, record.source_max_id) if record.source_max_id else None
        if (_day_count(db, tenant_id, day, after=recorded) if recorded else _day_count(db, tenant_id, day)) == 0:
            continue
        result = close_day(db, tenant_id, day, now=now)
        db.commit()
        if result.action != "unchanged":
            out.append(result)
    return out


@dataclass
class PrunedDay:
    day: date
    rows: int
    before: Optional[datetime]
    #: The day was not pruned: rows it did not read hide at positions it passed.
    held: bool = False


def prune_rolled_up(
    db: Session, tenant_id: str, cutoff: datetime, *, batch: int,
    delete_rows: Callable[[List[Any]], int], now: Optional[datetime] = None,
) -> List[PrunedDay]:
    """Delete, in the caller's transaction, up to `batch` audit rows older
    than `cutoff` that a roll-up has read, day by day in order, each day
    under its lock, and mark on each day what was pruned. Stops at the
    first day with rows that is not closed. `delete_rows(rows)` deletes the
    selected rows (`id, chain_id, chain_seq, row_hash, timestamp`) and
    answers how many went. What goes is first added to the day's pruned part
    (`cost_rollup_pruned_daily`), from the very rows deleted.

    A day with rows its roll-up never read (at positions the close passed) is
    closed again first, under the lock the prune already holds: the rows are
    folded in and the day is then pruned. Only a day that close could not
    repair is held, with a `cost_rollup_day_held` finding."""
    now = now or datetime.now(timezone.utc)
    out: List[PrunedDay] = []
    held: List[Tuple[date, int]] = []
    left = batch
    since: Optional[date] = None
    limit = day_of(cutoff) + timedelta(days=1)
    while left > 0:
        day = _next_day_with_rows(db, tenant_id, since, limit)
        if day is None:
            break
        since = day + timedelta(days=1)
        lock_day(db, tenant_id, day)
        record = db.get(CostRollupDay, (tenant_id, day), populate_existing=True)
        if record is None:
            break  # an open day: nothing from it on is pruned
        if not record.source_max_id:
            continue  # closed with no rows; what landed since is not rolled up yet
        position = (record.source_max_created_at, record.source_max_id)
        read_left = _day_count(db, tenant_id, day, upto=position)
        if read_left > int(record.row_count) - int(record.pruned_rows or 0):
            # Rows the roll-up never read: read them now (the lock is ours).
            close_day(db, tenant_id, day, now=now)
            record = db.get(CostRollupDay, (tenant_id, day), populate_existing=True)
            position = (record.source_max_created_at, record.source_max_id)
            read_left = _day_count(db, tenant_id, day, upto=position)
        if read_left > int(record.row_count) - int(record.pruned_rows or 0):
            # Still more rows at or before the last position read than the
            # roll-up read and the prune took, though the day was closed
            # again: its day is not pruned until a close accounts for them.
            log.warning(
                "cost roll-up: tenant %s day %s has %d audit rows the roll-up did not read at "
                "positions it passed; its rows are kept",
                tenant_id, day, read_left - (int(record.row_count) - int(record.pruned_rows or 0)),
            )
            held.append((day, read_left - (int(record.row_count) - int(record.pruned_rows or 0))))
            raise_finding(
                db, tenant_id, FINDING_DAY_HELD,
                f"Audit retention is holding back {day.isoformat()}: its cost roll-up has not read every row",
                {"day": day.isoformat(), "unread_rows": held[-1][1], "cutoff": cutoff.isoformat()},
                key=day.isoformat(),
            )
            continue
        resolve_finding(
            db, tenant_id, FINDING_DAY_HELD, day.isoformat(),
            f"Every audit row of {day.isoformat()} is read by its cost roll-up.",
        )
        start = day_start(day)
        until = min(cutoff, start + timedelta(days=1))
        rows = db.execute(
            select(ProxyLog.id, ProxyLog.chain_id, ProxyLog.chain_seq, ProxyLog.row_hash, ProxyLog.timestamp)
            .where(
                ProxyLog.tenant_id == tenant_id,
                ProxyLog.timestamp >= start,
                ProxyLog.timestamp < until,
                tuple_(ProxyLog.created_at, ProxyLog.id)
                <= tuple_(literal(record.source_max_created_at), literal(record.source_max_id)),
            )
            .order_by(ProxyLog.timestamp, ProxyLog.id)
            .limit(left)
        ).all()
        if not rows:
            continue
        # The part retention takes is rolled up from the rows it deletes, before they go.
        _add_into(
            db, tenant_id, day,
            _merge(live_rows(db, tenant_id, None, None, only_ids=[r[0] for r in rows])),
            CostRollupPruned,
        )
        gone = delete_rows(rows)
        # All rolled-up rows before the cut went, or (the batch ran out)
        # every one up to the last deleted.
        reached = until if len(rows) < left else _as_aware(rows[-1][4]) + timedelta(microseconds=1)
        previous = _as_aware(record.pruned_before)
        record.pruned_before = max(reached, previous) if previous else reached
        record.pruned_rows = int(record.pruned_rows or 0) + gone
        db.flush()
        out.append(PrunedDay(day, gone, record.pruned_before))
        left -= len(rows)
    for day, _unread in held:
        out.append(PrunedDay(day, 0, None, held=True))
    return out


def _as_aware(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment


def erase_user(db: Session, tenant_id: str, user_id: str) -> int:
    """An erased subject's rows of the roll-up (and of the part retention
    deleted) lose their user: each is merged into the row of the same grain
    without a user. Answers the rows merged. The caller commits."""
    merged = 0
    for model in (CostRollupDaily, CostRollupPruned):
        rows = (
            db.query(model)
            .filter(model.tenant_id == tenant_id, model.user_id == str(user_id))
            .all()
        )
        for row in rows:
            grain = tuple(None if c == "user_id" else getattr(row, c) for c in GRAIN)
            target = (
                db.query(model)
                .filter(*_grain_filter(model, tenant_id, _as_date(row.day), grain))
                .first()
            )
            if target is None:
                row.user_id = None
                db.flush()
                continue
            target.calls = int(target.calls) + int(row.calls)
            target.failed_calls = int(target.failed_calls) + int(row.failed_calls)
            target.unpriced_calls = int(target.unpriced_calls) + int(row.unpriced_calls)
            target.cost_usd = Decimal(str(target.cost_usd)) + Decimal(str(row.cost_usd))
            target.total_tokens = int(target.total_tokens) + int(row.total_tokens)
            db.delete(row)
            db.flush()
        merged += len(rows)
    return merged


# ---------------------------------------------------------------------------
# The findings
# ---------------------------------------------------------------------------

def _fingerprint(finding: str, tenant_id: str, key: Optional[str]) -> str:
    return f"{finding}:{tenant_id}" + (f":{key}" if key else "")


def raise_finding(
    db: Session, tenant_id: str, finding: str, title: str, evidence: Dict[str, Any], *, key: Optional[str] = None,
) -> None:
    """One warning in the assurance inbox, deduplicated per tenant and finding
    (and per `key`, for a finding that is about one day)."""
    from app.services.assurance_inbox import AssuranceInboxService

    AssuranceInboxService().raise_item(
        db,
        tenant_id=tenant_id,
        category=INBOX_CATEGORY,
        severity="warning",
        fingerprint=_fingerprint(finding, tenant_id, key),
        title=title,
        evidence={"finding": finding, **evidence},
    )


def resolve_finding(db: Session, tenant_id: str, finding: str, key: str, note: str) -> bool:
    """Resolve the open finding about `key` (a day), as fixed by the roll-up
    itself. Never raises: a trouble with the inbox must not stop a close or a
    prune. True when one was resolved.

    The resolve runs in a savepoint of the caller's transaction: a statement
    the database refuses (which on Postgres aborts the transaction it runs
    in) rolls back only the resolve, so the close or prune that called it
    goes on and commits, and the finding stays open for the next one."""
    from app.database.models.assurance_inbox import (
        DISPOSITION_FIXED,
        INBOX_STATE_RESOLVED,
        AssuranceInboxItem,
    )
    from app.services.assurance_inbox import AssuranceInboxService

    try:
        with db.begin_nested():
            item = (
                db.query(AssuranceInboxItem)
                .filter(
                    AssuranceInboxItem.tenant_id == tenant_id,
                    AssuranceInboxItem.fingerprint == _fingerprint(finding, tenant_id, key),
                    AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
                )
                .with_for_update()
                .first()
            )
            if item is None:
                return False
            AssuranceInboxService().resolve(
                db, item, admin=FINDING_ACTOR, disposition=DISPOSITION_FIXED, note=note,
            )
            db.flush()
        return True
    except Exception:  # noqa: BLE001 - the inbox never stops the roll-up
        log.exception("cost roll-up: could not resolve the %s finding of %s", finding, key)
        return False


# ---------------------------------------------------------------------------
# The scheduler
# ---------------------------------------------------------------------------

#: How often the roll-up looks for days to close.
TICK_INTERVAL_SECONDS = 900


def run_tenant(db: Session, tenant_id: str, *, now: Optional[datetime] = None,
               written: Optional[WrittenThrough] = None) -> TenantTick:
    """One tick for one tenant: close the due days, re-check the last seven
    closed days, raise the findings."""
    now = now or datetime.now(timezone.utc)
    tick = close_due_days(db, tenant_id, now=now, written=written)
    for result in recheck_closed_days(db, tenant_id, now=now):
        tick.reclosed.append(result.day)
        log.warning(
            "cost roll-up: tenant %s day %s %s after audit rows landed for it late",
            tenant_id, result.day, result.action,
        )
        raise_finding(
            db, tenant_id, FINDING_RECLOSED,
            f"Audit rows landed for a closed day ({result.day.isoformat()}); its cost roll-up was updated",
            {"day": result.day.isoformat(), "action": result.action, "rows_added": result.added_rows},
        )
        db.commit()
    if tick.lagging and tick.open_day is not None:
        log.warning("cost roll-up: tenant %s day %s is still open", tenant_id, tick.open_day)
        raise_finding(
            db, tenant_id, FINDING_LAGGING,
            f"The cost roll-up of {tick.open_day.isoformat()} is still open, more than 48 hours after the day ended",
            {"day": tick.open_day.isoformat()},
        )
        db.commit()
    return tick


def run_once(*, now: Optional[datetime] = None, written: Optional[WrittenThrough] = None) -> List[TenantTick]:
    """One tick across every tenant; one tenant's failure does not stop the rest."""
    from app.database import SessionLocal
    from app.database.models.tenant import Tenant

    now = now or datetime.now(timezone.utc)
    db = SessionLocal()
    out: List[TenantTick] = []
    try:
        cached: List[Optional[datetime]] = []

        def once(at: datetime) -> Optional[datetime]:
            # The watermark is read once per tick, not once per tenant.
            if not cached:
                cached.append((written or audit_written_through)(at))
            return cached[0]

        for (tenant_id,) in db.query(Tenant.id).all():
            try:
                out.append(run_tenant(db, tenant_id, now=now, written=once))
            except Exception:  # noqa: BLE001 - one tenant must not stop the others
                db.rollback()
                log.exception("cost roll-up: tick failed for tenant %s", tenant_id)
    finally:
        db.close()
    return out


async def cost_rollup_loop() -> None:
    import asyncio

    from app.services.scheduler_leader import run_as_leader

    while True:
        try:
            await asyncio.to_thread(run_as_leader, "cost_rollup", run_once)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            log.exception("cost roll-up: tick crashed")
        await asyncio.sleep(TICK_INTERVAL_SECONDS)


def start_cost_rollup_scheduler():
    """Spawn the loop. Called once at startup; one worker per tick does the work."""
    import asyncio

    return asyncio.create_task(cost_rollup_loop(), name="cost-rollup-scheduler")


__all__ = [
    "AUDIT_SPOOL_KEYS",
    "WATERMARK_PREFIX",
    "WrittenThrough",
    "CLOSE_GRACE",
    "CloseResult",
    "CostRow",
    "FINDING_ACTOR",
    "FINDING_BLOCKS_PRUNE",
    "FINDING_DAY_HELD",
    "FINDING_LAGGING",
    "FINDING_RECLOSED",
    "INBOX_CATEGORY",
    "MEASURES",
    "aggregate",
    "audit_written_through",
    "close_day",
    "close_due_days",
    "closable",
    "day_of",
    "day_start",
    "erase_user",
    "failed_expr",
    "fold_late_rows",
    "lock_day",
    "prune_rolled_up",
    "is_closed",
    "live_rows",
    "prunable_before",
    "written_through",
    "raise_finding",
    "resolve_finding",
    "recheck_closed_days",
    "run_once",
    "run_tenant",
    "start_cost_rollup_scheduler",
    "stored_rows",
]
