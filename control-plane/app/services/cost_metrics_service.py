# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
FinOps cost attribution for Mission Control's Cost tab.

Two planes, two sources:

* **Governed** (traffic through the gateway) is read from the audit log, so
  every figure here counts the same calls at the same prices as the run
  ledger: model calls at their model cost, and every dispatched priced call
  (a tool call, resource read, prompt get, skill invocation or A2A task) at
  its declared price whatever the upstream answered, failed calls included.
  A closed UTC day is read from its daily roll-up (`cost_rollup_daily`); the
  days not closed yet, and the parts of a window that cut a day, are read
  live from `proxy_logs` with the very same aggregate (`app/services/
  cost_rollup.py`), so the two cannot count differently.
* **Observed** (imported provider telemetry) has no audit rows and is read
  from `usage_logs` (`source LIKE 'import:%'`).

Every view (the breakdown and its model / tool split, the monthly model
economics, the composition series, the FOCUS export) is built from the same
cost rows, so the views agree with one another as well.
"""

from __future__ import annotations

import calendar
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.constants.pricing import (
    COST_KIND_MODEL,
    PRICE_KIND_A2A_TASK,
    PRICE_KIND_PROMPT,
    PRICE_KIND_RESOURCE,
    PRICE_KIND_SKILL,
    PRICE_KIND_TOOL,
    PRICE_KINDS,
)
from app.core.logging_system import BrutorLogger
from app.database.models.cost_rollup import CostRollupDay
from app.database.models.end_user import EndUser
from app.database.models.resource_group import ResourceGroup
from app.database.models.usage_log import UsageLog
from app.services import cost_rollup
from app.services.metrics_window import group_id_filter, previous_window, resolve_window

PLANE_GOVERNED = "governed"
PLANE_OBSERVED = "observed"

#: The two sides of the cost split: what models cost and what everything an
#: agent uses that is not a model costs (declared prices of every kind).
RESOURCE_TYPE_MODEL = "model"
RESOURCE_TYPE_TOOL = "tool"

#: Series dimensions.
SERIES_DIMENSIONS = ("provider", "model", "team", "resource_type", "price_kind")

#: FOCUS wording per price kind: the charge, and the unit of its quantity.
CHARGE_DESCRIPTIONS = {
    PRICE_KIND_TOOL: "Declared tool price",
    PRICE_KIND_RESOURCE: "Declared resource price",
    PRICE_KIND_PROMPT: "Declared prompt price",
    PRICE_KIND_SKILL: "Declared skill price",
    PRICE_KIND_A2A_TASK: "Declared A2A task price",
}
CONSUMED_UNITS = {
    PRICE_KIND_TOOL: "calls",
    PRICE_KIND_RESOURCE: "reads",
    PRICE_KIND_PROMPT: "gets",
    PRICE_KIND_SKILL: "invocations",
    PRICE_KIND_A2A_TASK: "tasks",
}


def _plane_wants(plane: Optional[str], which: str) -> bool:
    """Whether the selected plane (governed | observed | all/None) includes `which`."""
    if not plane or plane.lower() == "all":
        return True
    return plane.lower() == which


def _group_ids(group_id: Optional[str]) -> Optional[List[str]]:
    if not group_id:
        return None
    ids = [g.strip() for g in str(group_id).split(",") if g.strip()]
    return ids or None


@dataclass
class _Row:
    """One cost row of either plane: a UTC day and grain with its measures."""

    day: date
    plane: str
    cost_kind: str                       # model, a price kind, or (observed) a resource type
    provider: Optional[str]
    model_name: Optional[str]
    target_id: Optional[str]
    target_name: Optional[str]
    capability_name: Optional[str]
    group_id: Optional[str]
    group_name: Optional[str]
    user_id: Optional[str]
    calls: int
    failed: int
    unpriced: int
    cost: float
    tokens: int
    # The list price behind a declared price (priced kinds of the governed
    # plane): the currency it was declared in, the amount, the rate.
    list_currency: Optional[str] = None
    list_unit_price: Optional[Decimal] = None
    fx_rate: Optional[Decimal] = None

    @property
    def resource_type(self) -> Optional[str]:
        if self.cost_kind == COST_KIND_MODEL:
            return RESOURCE_TYPE_MODEL
        if self.cost_kind in PRICE_KINDS:
            return RESOURCE_TYPE_TOOL
        return None


def _exact(value: Optional[Decimal]) -> Optional[str]:
    """An exact decimal as its shortest text (a FOCUS cell), None for none."""
    if value is None:
        return None
    return format(Decimal(value).normalize(), "f")


def _user_key(user_id: Optional[str]) -> Any:
    """End users are numbered; the key reads as the number it is."""
    if user_id is None:
        return None
    return int(user_id) if str(user_id).isdigit() else user_id


def governed_cost_rows(
    db: Session,
    tenant_id: str,
    start: Optional[datetime],
    end: Optional[datetime],
    group_ids: Optional[Sequence[str]] = None,
) -> List[cost_rollup.CostRow]:
    """The governed cost rows of [`start`, `end`): the closed days the window
    covers whole from the daily roll-up, everything else (the days not closed
    yet, and the part of a day the window cuts) live from the audit log with
    the roll-up's own aggregate."""
    limit = end or datetime.now(timezone.utc)
    q = db.query(CostRollupDay.day).filter(CostRollupDay.tenant_id == tenant_id)
    if start is not None:
        q = q.filter(CostRollupDay.day >= cost_rollup.day_of(start))
    q = q.filter(CostRollupDay.day <= cost_rollup.day_of(limit))
    whole: List[date] = []
    for (value,) in q.all():
        d = cost_rollup._as_date(value)
        begins = cost_rollup.day_start(d)
        if (start is None or begins >= start) and begins + timedelta(days=1) <= limit:
            whole.append(d)
    whole.sort()

    rows = cost_rollup.stored_rows(db, tenant_id, whole, group_ids=group_ids)
    cursor = start
    for d in whole:
        begins = cost_rollup.day_start(d)
        if cursor is None or cursor < begins:
            rows.extend(cost_rollup.live_rows(db, tenant_id, cursor, begins, group_ids=group_ids))
        cursor = begins + timedelta(days=1)
    if end is None or cursor is None or cursor < end:
        rows.extend(cost_rollup.live_rows(db, tenant_id, cursor, end, group_ids=group_ids))
    return rows


class CostMetricsService:
    """Read-only FinOps aggregations: governed from the audit log, observed from usage_logs."""

    def __init__(self, logger: Optional[BrutorLogger] = None):
        self.logger = logger or BrutorLogger("cost-metrics-service")

    # ------------------------------------------------------------------ #
    # The one row source
    # ------------------------------------------------------------------ #
    def _rows(
        self,
        db: Session,
        tenant_id: str,
        start: Optional[datetime],
        end: Optional[datetime],
        plane: Optional[str],
        group_id: Optional[str],
    ) -> List[_Row]:
        group_ids = _group_ids(group_id)
        out: List[_Row] = []
        if _plane_wants(plane, PLANE_GOVERNED):
            for r in governed_cost_rows(db, tenant_id, start, end, group_ids):
                out.append(_Row(
                    day=r.day, plane=PLANE_GOVERNED, cost_kind=r.cost_kind, provider=r.provider,
                    model_name=r.model_name, target_id=r.target_id, target_name=r.target_name,
                    capability_name=r.capability_name, group_id=r.group_id, group_name=None,
                    user_id=r.user_id, calls=r.calls, failed=r.failed_calls, unpriced=r.unpriced_calls,
                    cost=float(r.cost_usd), tokens=r.total_tokens, list_currency=r.list_currency,
                    list_unit_price=r.list_unit_price, fx_rate=r.fx_rate,
                ))
        if _plane_wants(plane, PLANE_OBSERVED):
            out.extend(self._observed_rows(db, tenant_id, start, end, group_id))
        return out

    @staticmethod
    def _observed_rows(
        db: Session, tenant_id: str, start: Optional[datetime], end: Optional[datetime],
        group_id: Optional[str],
    ) -> List[_Row]:
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            day_expr = func.to_char(func.timezone("UTC", UsageLog.created_at), "YYYY-MM-DD")
        else:
            day_expr = func.strftime("%Y-%m-%d", UsageLog.created_at)
        q = db.query(
            day_expr.label("day"), UsageLog.resource_type, UsageLog.provider, UsageLog.model_name,
            UsageLog.group_id, UsageLog.group_name, UsageLog.user_id,
            func.count(UsageLog.id), func.coalesce(func.sum(UsageLog.estimated_cost), 0.0),
            func.coalesce(func.sum(UsageLog.total_tokens), 0),
        ).filter(UsageLog.tenant_id == tenant_id, UsageLog.source.like("import:%"))
        if start is not None:
            q = q.filter(UsageLog.created_at >= start)
        if end is not None:
            q = q.filter(UsageLog.created_at < end)
        gf = group_id_filter(UsageLog.group_id, group_id)
        if gf is not None:
            q = q.filter(gf)
        q = q.group_by(
            "day", UsageLog.resource_type, UsageLog.provider, UsageLog.model_name,
            UsageLog.group_id, UsageLog.group_name, UsageLog.user_id,
        )
        out = []
        for day, rtype, provider, model, gid, gname, uid, n, cost, toks in q.all():
            out.append(_Row(
                day=date.fromisoformat(str(day)[:10]), plane=PLANE_OBSERVED,
                cost_kind=COST_KIND_MODEL if (rtype or "llm") == "llm" else rtype,
                provider=provider, model_name=model, target_id=None, target_name=None,
                capability_name=None, group_id=gid, group_name=gname,
                user_id=None if uid is None else str(uid), calls=int(n), failed=0, unpriced=0,
                cost=float(cost or 0.0), tokens=int(toks or 0),
            ))
        return out

    # ------------------------------------------------------------------ #
    # Names
    # ------------------------------------------------------------------ #
    @staticmethod
    def _group_names(db: Session, tenant_id: str, rows: Iterable[_Row]) -> Dict[str, str]:
        ids = {r.group_id for r in rows if r.group_id}
        names: Dict[str, str] = {}
        for r in rows:
            if r.group_id and r.group_name and r.group_id not in names:
                names[r.group_id] = r.group_name
        if ids:
            for gid, disp, name in (
                db.query(ResourceGroup.id, ResourceGroup.display_name, ResourceGroup.name)
                .filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.id.in_(sorted(ids)))
                .all()
            ):
                # The group's current name wins over the name a row carried.
                names[gid] = disp or name or names.get(gid) or gid
        return names

    @staticmethod
    def _user_names(db: Session, tenant_id: str, keys: Iterable[Any]) -> Dict[Any, str]:
        ids = [k for k in keys if isinstance(k, int)]
        out: Dict[Any, str] = {}
        if ids:
            for uid, username, email in (
                db.query(EndUser.id, EndUser.username, EndUser.email)
                .filter(EndUser.tenant_id == tenant_id, EndUser.id.in_(ids)).all()
            ):
                out[uid] = username or email
        return out

    # ------------------------------------------------------------------ #
    # Cost breakdown
    # ------------------------------------------------------------------ #
    @staticmethod
    def _totals(rows: Iterable[_Row]) -> Dict[str, Any]:
        cost, toks, reqs = 0.0, 0, 0
        for r in rows:
            cost += r.cost
            toks += r.tokens
            reqs += r.calls
        return {"cost": cost, "tokens": toks, "requests": reqs}

    @staticmethod
    def _by_resource_type(rows: Iterable[_Row]) -> Dict[str, Any]:
        """Model rows and declared-price rows, the latter per price kind."""
        model = {"cost": 0.0, "requests": 0, "failed": 0}
        tool = {
            "cost": 0.0, "requests": 0, "failed": 0, "unpriced": 0,
            "by_kind": {k: {"cost": 0.0, "requests": 0, "unpriced": 0} for k in PRICE_KINDS},
        }
        for r in rows:
            if r.resource_type == RESOURCE_TYPE_MODEL:
                model["cost"] += r.cost
                model["requests"] += r.calls
                model["failed"] += r.failed
            elif r.resource_type == RESOURCE_TYPE_TOOL:
                tool["cost"] += r.cost
                tool["requests"] += r.calls
                tool["failed"] += r.failed
                tool["unpriced"] += r.unpriced
                kind = tool["by_kind"][r.cost_kind]
                kind["cost"] += r.cost
                kind["requests"] += r.calls
                kind["unpriced"] += r.unpriced
        return {RESOURCE_TYPE_MODEL: model, RESOURCE_TYPE_TOOL: tool}

    @staticmethod
    def _dimension(rows: Iterable[_Row], key: Callable[[_Row], Any]) -> Dict[Any, Dict[str, Any]]:
        out: Dict[Any, Dict[str, Any]] = {}
        for r in rows:
            k = key(r)
            if k is None:
                continue
            agg = out.setdefault(k, {"cost": 0.0, "tokens": 0, "requests": 0})
            agg["cost"] += r.cost
            agg["tokens"] += r.tokens
            agg["requests"] += r.calls
        return out

    @staticmethod
    def _top(agg: Dict[Any, Dict[str, Any]], top_n: int) -> List[Tuple[Any, Dict[str, Any]]]:
        return sorted(agg.items(), key=lambda kv: (-kv[1]["cost"], str(kv[0])))[:top_n]

    _DIMENSIONS: Dict[str, Callable[[_Row], Any]] = {
        "by_provider": lambda r: r.provider,
        "by_model": lambda r: r.model_name,
        "by_team": lambda r: r.group_id,
        "by_user": lambda r: _user_key(r.user_id),
    }

    def breakdown(
        self,
        db: Session,
        tenant_id: str,
        period_hours: int = 720,
        plane: Optional[str] = None,
        top_n: int = 10,
        group_id: Optional[str] = None,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
        compare: bool = False,
    ) -> Dict[str, Any]:
        """Cost + tokens grouped by provider / model / team / user, the totals,
        the governed-vs-observed split, and the model / tool split
        (`by_resource_type`, the tool side per price kind, with failed and
        unpriced calls).

        ``group_id`` scopes every figure to one or more Resource Groups (an
        AI System is a Resource Group). ``start``/``end`` select an explicit
        calendar window (overrides ``period_hours``). With ``compare=True``
        the response carries the equal-length preceding window: its totals,
        its model / tool split and per-row previous cost/requests. All-time
        windows get no comparison."""
        window_start, window_end = resolve_window(period_hours, start, end)
        every = self._rows(db, tenant_id, window_start, window_end, None, group_id)
        rows = [r for r in every if _plane_wants(plane, r.plane)]

        dims = {name: self._dimension(rows, key) for name, key in self._DIMENSIONS.items()}
        group_names = self._group_names(db, tenant_id, rows)
        top_users = self._top(dims["by_user"], top_n)
        user_names = self._user_names(db, tenant_id, [k for k, _ in top_users])

        def _entry(k: Any, v: Dict[str, Any], name: Optional[str] = None) -> Dict[str, Any]:
            e = {"key": k, "cost": float(v["cost"]), "tokens": int(v["tokens"]), "requests": int(v["requests"])}
            if name is not None:
                e["name"] = name
            return e

        out_dims = {
            "by_provider": [_entry(k, v) for k, v in self._top(dims["by_provider"], top_n)],
            "by_model": [_entry(k, v) for k, v in self._top(dims["by_model"], top_n)],
            "by_team": [_entry(k, v, group_names.get(k, k)) for k, v in self._top(dims["by_team"], top_n)],
            "by_user": [_entry(k, v, user_names.get(k) or f"user:{k}") for k, v in top_users],
        }

        previous: Optional[Dict[str, Any]] = None
        if compare:
            prev_start, prev_end = previous_window(window_start, window_end)
            if prev_start is not None:
                prev_rows = [
                    r for r in self._rows(db, tenant_id, prev_start, prev_end, None, group_id)
                    if _plane_wants(plane, r.plane)
                ]
                for name, key in self._DIMENSIONS.items():
                    prev = self._dimension(prev_rows, key)
                    for row in out_dims[name]:
                        p = prev.get(row["key"])
                        # 0.0, not None: a key absent from the previous
                        # window genuinely spent nothing then — that IS
                        # the delta ("new spend"), not missing data.
                        row["prev_cost"] = float(p["cost"]) if p else 0.0
                        row["prev_requests"] = int(p["requests"]) if p else 0
                previous = {
                    "start": prev_start.isoformat(),
                    "end": prev_end.isoformat() if prev_end else None,
                    "totals": self._totals(prev_rows),
                    "by_resource_type": self._by_resource_type(prev_rows),
                }

        return {
            "period_hours": period_hours,
            "window": {
                "start": window_start.isoformat() if window_start else None,
                "end": window_end.isoformat() if window_end else None,
            },
            "plane": plane or "all",
            "totals": self._totals(rows),
            # The two-plane hero: always both, whatever plane is selected.
            "by_source": {
                PLANE_GOVERNED: self._totals(r for r in every if r.plane == PLANE_GOVERNED),
                PLANE_OBSERVED: self._totals(r for r in every if r.plane == PLANE_OBSERVED),
            },
            "by_resource_type": self._by_resource_type(rows),
            **out_dims,
            "previous": previous,
            "currency": "USD",
        }

    # ------------------------------------------------------------------ #
    # Monthly model economics series
    # ------------------------------------------------------------------ #
    def monthly(
        self,
        db: Session,
        tenant_id: str,
        months: int = 12,
        plane: Optional[str] = None,
        group_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Per-calendar-month model cost/requests/tokens for the last
        ``months`` months, plus the derived unit cost per 1,000 requests.

        Feeds Mission Control's "LLM Economics" tab charts: reduction work
        (smart routing, semantic cache) shows up as a falling unit-cost
        line even while the volume bars keep growing. Model rows only:
        declared prices bill per call, and mixing them in would flatten the
        very signal this series exists to show."""
        months = max(1, min(int(months or 12), 36))
        now = datetime.now(timezone.utc)
        year = now.year
        month = now.month - (months - 1)
        while month <= 0:
            month += 12
            year -= 1
        window_start = datetime(year, month, 1, tzinfo=timezone.utc)

        buckets: Dict[str, Dict[str, Any]] = {}
        for r in self._rows(db, tenant_id, window_start, None, plane, group_id):
            if r.cost_kind != COST_KIND_MODEL:
                continue
            b = buckets.setdefault(r.day.strftime("%Y-%m"), {"cost": 0.0, "tokens": 0, "requests": 0})
            b["cost"] += r.cost
            b["tokens"] += r.tokens
            b["requests"] += r.calls
        data = [
            {
                "month": key,
                "cost_usd": round(b["cost"], 6),
                "tokens": int(b["tokens"]),
                "requests": int(b["requests"]),
                "unit_cost_per_1k_usd": round(b["cost"] / b["requests"] * 1000.0, 4) if b["requests"] else 0.0,
            }
            for key, b in sorted(buckets.items())
        ]
        return {
            "months": months,
            "plane": plane or "all",
            "group_id": group_id,
            "currency": "USD",
            "data": data,
        }

    # ------------------------------------------------------------------ #
    # Cost composition series (stacked-area feed)
    # ------------------------------------------------------------------ #
    _SERIES_KEYS: Dict[str, Callable[[_Row], Any]] = {
        "provider": lambda r: r.provider,
        "model": lambda r: r.model_name,
        "team": lambda r: r.group_id,
        "resource_type": lambda r: r.resource_type,
        "price_kind": lambda r: r.cost_kind if r.resource_type else None,
    }

    def series(
        self,
        db: Session,
        tenant_id: str,
        dimension: str = "provider",
        period_hours: int = 2160,
        plane: Optional[str] = None,
        group_id: Optional[str] = None,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
        top_n: int = 5,
    ) -> Dict[str, Any]:
        """Daily cost per dimension value — the feed for the Cost tab's
        composition-over-time area chart. Dimensions: provider, model,
        team, `resource_type` (model, tool) and `price_kind` (model, tool,
        resource, prompt, skill, a2a_task).

        Always DAILY buckets; the client rolls days up to weeks/months with
        the grain rule every other dashboard uses. Keys beyond the window's
        top ``top_n`` collapse into ``"other"`` so the bands still sum to
        the real total."""
        key_of = self._SERIES_KEYS.get(dimension)
        if key_of is None:
            raise ValueError(f"unknown dimension: {dimension!r}")
        window_start, window_end = resolve_window(period_hours, start, end)
        rows = [r for r in self._rows(db, tenant_id, window_start, window_end, plane, group_id)
                if key_of(r) is not None]

        totals: Dict[Any, float] = defaultdict(float)
        for r in rows:
            totals[key_of(r)] += r.cost
        top_keys = [k for k, _ in sorted(totals.items(), key=lambda kv: (-kv[1], str(kv[0])))[:top_n]]

        points: Dict[str, Dict[str, Dict[str, float]]] = {}
        for r in rows:
            slot = points.setdefault(r.day.isoformat(), {})
            k = key_of(r)
            k = k if k in top_keys else "other"
            agg = slot.setdefault(k, {"cost": 0.0, "requests": 0})
            agg["cost"] += r.cost
            agg["requests"] += r.calls

        names: Dict[str, str] = {}
        if dimension == "team" and top_keys:
            names = self._group_names(db, tenant_id, [r for r in rows if r.group_id in top_keys])

        return {
            "dimension": dimension,
            "grain": "day",
            "plane": plane or "all",
            "keys": [{"key": k, "name": names.get(k, k)} for k in top_keys] + (
                [{"key": "other", "name": "Other"}]
                if any("other" in day_vals for day_vals in points.values()) else []
            ),
            "window": {
                "start": window_start.isoformat() if window_start else None,
                "end": window_end.isoformat() if window_end else None,
            },
            "data": [
                {
                    "date": day,
                    "values": {
                        k: {"cost": round(v["cost"], 6), "requests": v["requests"]}
                        for k, v in day_vals.items()
                    },
                }
                for day, day_vals in sorted(points.items())
            ],
            "currency": "USD",
        }

    # ------------------------------------------------------------------ #
    # Savings — cost avoided by the reducers
    # ------------------------------------------------------------------ #
    def savings(
        self,
        db: Session,
        tenant_id: str,
        period_hours: int = 2160,
        group_id: Optional[str] = None,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """What the reducers avoided spending, honestly labelled.

        Two components, deliberately kept apart because their evidence
        differs in kind:

          * **Gateway cache** (response + semantic): hits never reached a
            provider, so their avoided cost is an *estimate* — hits × the
            window's average cost of a comparable non-cached LLM request.
            The basis is returned so the arithmetic is checkable.
          * **Provider prompt cache**: the provider's own reported
            discount, summed from the per-request ledger — *measured*,
            not estimated.

        Governed traffic only (proxy_logs is the inline plane); imported
        telemetry carries no cache signals to reason from.
        """
        from app.database.models.proxy_log import ProxyLog

        window_start, window_end = resolve_window(period_hours, start, end)

        conds = [ProxyLog.tenant_id == tenant_id, ProxyLog.proxy_type == "llm"]
        if window_start is not None:
            conds.append(ProxyLog.timestamp >= window_start)
        if window_end is not None:
            conds.append(ProxyLog.timestamp < window_end)
        gf = group_id_filter(ProxyLog.resource_group_id, group_id)
        if gf is not None:
            conds.append(gf)

        hit = ProxyLog.llm_cache_hit.is_(True)
        cost = func.coalesce(ProxyLog.llm_estimated_cost_usd, 0.0)

        row = (
            db.query(
                func.count(ProxyLog.id),                                     # 0 llm reqs
                func.sum(case((hit, 1), else_=0)),                           # 1 cache hits
                func.coalesce(func.sum(case((~hit, cost), else_=0.0)), 0.0),  # 2 non-cached cost
                func.sum(case((~hit, 1), else_=0)),                          # 3 non-cached reqs
                func.coalesce(func.sum(func.coalesce(ProxyLog.llm_tokens_saved, 0)), 0),   # 4
                func.coalesce(func.sum(func.coalesce(ProxyLog.prompt_cache_savings_usd, 0.0)), 0.0),  # 5
            )
            .filter(*conds)
            .one()
        )

        total_llm = int(row[0] or 0)
        hits = int(row[1] or 0)
        non_cached_cost = float(row[2] or 0.0)
        non_cached_reqs = int(row[3] or 0)
        tokens_saved = int(row[4] or 0)
        prompt_cache_usd = float(row[5] or 0.0)

        avg_noncached = (non_cached_cost / non_cached_reqs) if non_cached_reqs else None
        cache_avoided = (hits * avg_noncached) if (hits and avg_noncached is not None) else 0.0

        return {
            "window": {
                "start": window_start.isoformat() if window_start else None,
                "end": window_end.isoformat() if window_end else None,
            },
            "plane": "governed",
            "llm_requests": total_llm,
            "gateway_cache": {
                "hits": hits,
                "hit_rate": round(hits / total_llm, 4) if total_llm else None,
                "tokens_saved": tokens_saved,
                "estimated_avoided_usd": round(cache_avoided, 4),
                # The basis makes the estimate auditable: hits × this number.
                "basis_avg_cost_per_noncached_request_usd": (
                    round(avg_noncached, 6) if avg_noncached is not None else None
                ),
                "estimated": True,
            },
            "provider_prompt_cache": {
                "savings_usd": round(prompt_cache_usd, 4),
                "measured": True,
            },
            "total_avoided_usd": round(cache_avoided + prompt_cache_usd, 4),
            "currency": "USD",
        }


    # ------------------------------------------------------------------ #
    # FOCUS export — the FinOps Open Cost & Usage Specification
    # ------------------------------------------------------------------ #
    #: FOCUS 1.x column subset this export conforms to, in spec casing, and
    #: the custom columns (FOCUS permits `x_`-prefixed ones) that carry the
    #: declared-price detail. Deliberately a documented SUBSET: every column
    #: we emit follows the spec's semantics; columns we cannot answer
    #: truthfully (SKU pricing, region, commitment discounts) are omitted
    #: rather than filled with guesses.
    FOCUS_COLUMNS = [
        "BilledCost", "EffectiveCost", "BillingAccountId", "BillingAccountName",
        "BillingCurrency", "BillingPeriodStart", "BillingPeriodEnd",
        "ChargePeriodStart", "ChargePeriodEnd", "ChargeCategory",
        "ChargeDescription", "ConsumedQuantity", "ConsumedUnit",
        "InvoiceIssuerName", "ProviderName", "PublisherName",
        "ResourceId", "ResourceName", "ResourceType",
        "ServiceCategory", "ServiceName", "SubAccountId", "SubAccountName",
        "Tags",
        "x_ToolName", "x_PriceKind", "x_FailedCalls", "x_UnpricedCalls",
        "x_ListCurrency", "x_ListUnitPrice", "x_FxRate",
    ]

    def focus_rows(
        self,
        db: Session,
        tenant_id: str,
        period_hours: int = 720,
        plane: Optional[str] = None,
        group_id: Optional[str] = None,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ):
        """Daily-grain cost rows mapped onto FOCUS columns.

        * A model row per UTC day × provider × model × resource group:
          ConsumedQuantity in tokens.
        * A declared-price row per UTC day × price kind × target (MCP
          server, skill or agent card) × item (tool, resource, prompt or
          card skill) × resource group: ServiceName the target,
          ChargeDescription "Declared tool price" (resource, prompt, skill,
          A2A task), ConsumedQuantity the dispatched calls in their unit
          (calls, reads, gets, invocations, tasks), BilledCost their declared
          prices; `x_ToolName` the item, `x_PriceKind` the kind,
          `x_FailedCalls` and `x_UnpricedCalls` the failed and unpriced
          calls among them. One row per list price: `x_ListCurrency` the
          currency the price was declared in, `x_ListUnitPrice` the declared
          price per call in it and `x_FxRate` the US dollars per unit it was
          charged at (USD and 1 for a price declared in US dollars; empty for
          the unpriced calls, which have no list price). BillingCurrency is
          always USD: BilledCost is what was charged.

        The governed rows are the audit log's, as every other cost view and
        the run ledger count them; observed rows are imported telemetry.
        BillingAccount = the tenant, SubAccount = the resource group,
        ChargePeriod = the UTC day, BillingPeriod = its month, Tags = the
        provenance plane. Yields dicts keyed by FOCUS_COLUMNS."""
        import json as _json

        window_start, window_end = resolve_window(period_hours, start, end)
        rows = self._rows(db, tenant_id, window_start, window_end, plane, group_id)

        grouped: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        for r in rows:
            priced = r.resource_type == RESOURCE_TYPE_TOOL
            key = (
                r.day, r.plane, r.cost_kind, r.provider, r.model_name,
                r.target_id if priced else None, r.target_name if priced else None,
                r.capability_name if priced else None, r.group_id,
                r.list_currency if priced else None,
                _exact(r.list_unit_price) if priced else None,
                _exact(r.fx_rate) if priced else None,
            )
            agg = grouped.setdefault(key, {"cost": 0.0, "tokens": 0, "calls": 0, "failed": 0, "unpriced": 0})
            agg["cost"] += r.cost
            agg["tokens"] += r.tokens
            agg["calls"] += r.calls
            agg["failed"] += r.failed
            agg["unpriced"] += r.unpriced
        group_names = self._group_names(db, tenant_id, rows)

        for key in sorted(grouped, key=lambda k: tuple("" if v is None else str(v) for v in k)):
            day, plane_of, kind, provider, model, target_id, target_name, item, gid, cur, unit, rate = key
            agg = grouped[key]
            y, m = day.year, day.month
            month_end_day = calendar.monthrange(y, m)[1]
            stamp = day.isoformat()
            row = {
                "BilledCost": round(agg["cost"], 8),
                "EffectiveCost": round(agg["cost"], 8),
                "BillingAccountId": tenant_id,
                "BillingAccountName": tenant_id,
                "BillingCurrency": "USD",
                "BillingPeriodStart": f"{y:04d}-{m:02d}-01T00:00:00Z",
                "BillingPeriodEnd": f"{y:04d}-{m:02d}-{month_end_day:02d}T23:59:59Z",
                "ChargePeriodStart": f"{stamp}T00:00:00Z",
                "ChargePeriodEnd": f"{stamp}T23:59:59Z",
                "ChargeCategory": "Usage",
                "ServiceCategory": "AI and Machine Learning",
                "SubAccountId": gid or "",
                "SubAccountName": group_names.get(gid, "") if gid else "",
                "Tags": _json.dumps({"brutor/plane": plane_of}),
                "x_FailedCalls": agg["failed"],
            }
            if kind in PRICE_KINDS:
                name = target_name or target_id or "unknown"
                row.update({
                    "ChargeDescription": CHARGE_DESCRIPTIONS[kind],
                    "ConsumedQuantity": agg["calls"],
                    "ConsumedUnit": CONSUMED_UNITS[kind],
                    "InvoiceIssuerName": name,
                    "ProviderName": name,
                    "PublisherName": name,
                    "ResourceId": target_id or "unknown",
                    "ResourceName": name,
                    "ResourceType": kind,
                    "ServiceName": name,
                    "x_ToolName": item or "",
                    "x_PriceKind": kind,
                    "x_UnpricedCalls": agg["unpriced"],
                    "x_ListCurrency": cur or "",
                    "x_ListUnitPrice": unit or "",
                    "x_FxRate": rate or "",
                })
            else:
                rtype = "llm" if kind == COST_KIND_MODEL else kind
                is_model = kind == COST_KIND_MODEL
                row.update({
                    "ChargeDescription": f"{model or rtype or 'usage'} via Brutor Agent Control",
                    "ConsumedQuantity": agg["tokens"] if is_model else agg["calls"],
                    "ConsumedUnit": "tokens" if is_model else "calls",
                    "InvoiceIssuerName": provider or "unknown",
                    "ProviderName": provider or "unknown",
                    "PublisherName": provider or "unknown",
                    "ResourceId": model or (rtype or "unknown"),
                    "ResourceName": model or (rtype or "unknown"),
                    "ResourceType": rtype or "llm",
                    "ServiceName": f"{provider or 'unknown'} ({rtype or 'llm'})",
                    "x_ToolName": "",
                    "x_PriceKind": "",
                    "x_UnpricedCalls": 0,
                    "x_ListCurrency": "",
                    "x_ListUnitPrice": "",
                    "x_FxRate": "",
                })
            yield row


    # ------------------------------------------------------------------ #
    # Budget burn-down + projection
    # ------------------------------------------------------------------ #
    def budgets(self, db: Session, tenant_id: str) -> Dict[str, Any]:
        """Per-resource-group monthly/daily budget burn-down vs
        `llm_global_limits.budget`, with a naive run-rate projection. Mirrors
        the advisory budget-alert math (subtree spend over usage_logs) but is
        read-only and returns every RG that carries a budget."""
        now = datetime.now(timezone.utc)
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        days_in_month = calendar.monthrange(now.year, now.month)[1]
        # Fractional days elapsed (>=1 hour floor so day-1 doesn't divide by ~0).
        days_elapsed = max((now - month_start).total_seconds() / 86400.0, 1.0 / 24)
        hours_elapsed = max((now - day_start).total_seconds() / 3600.0, 1.0 / 60)

        groups = (
            db.query(ResourceGroup)
            .filter(
                ResourceGroup.tenant_id == tenant_id,
                ResourceGroup.llm_global_limits.isnot(None),
            )
            .all()
        )

        items: List[Dict[str, Any]] = []
        for rg in groups:
            # llm_global_limits is an untyped JSON column; besides a proper
            # object it has been observed holding JSON null and even an
            # array (a `null::jsonb || object` concat produces one). One
            # malformed group must degrade to "no budget", not 500 the
            # whole burn-down panel.
            limits = rg.llm_global_limits
            if not isinstance(limits, dict):
                continue
            budget = (limits.get("budget") or {})
            if not isinstance(budget, dict):
                continue
            for period, period_start, limit_key, warn_key, projected in (
                ("monthly", month_start, "monthly_limit_usd",
                 "monthly_warning_percent", True),
                ("daily", day_start, "daily_limit_usd",
                 "daily_warning_percent", False),
            ):
                limit = budget.get(limit_key)
                if not limit or float(limit) <= 0:
                    continue
                limit = float(limit)
                warn = int(budget.get(warn_key) or 80)
                spend = self._subtree_spend(db, tenant_id, rg.hierarchy_path, period_start)
                util = (spend / limit) * 100.0 if limit else 0.0
                if projected:
                    proj = spend / days_elapsed * days_in_month
                else:
                    proj = spend / hours_elapsed * 24.0
                items.append({
                    "group_id": rg.id,
                    "group_name": rg.name,
                    "period": period,
                    "limit_usd": round(limit, 2),
                    "spend_usd": round(spend, 2),
                    "utilization_pct": round(util, 1),
                    "warning_pct": warn,
                    "over_warning": util >= warn,
                    "projected_usd": round(proj, 2),
                    "projected_over": proj > limit,
                })

        items.sort(key=lambda i: i["utilization_pct"], reverse=True)
        return {"budgets": items, "currency": "USD"}

    def _subtree_spend(
        self, db: Session, tenant_id: str, hpath: Optional[str], since: datetime
    ) -> float:
        """Current-period spend over an RG subtree (the RG + descendants),
        matched via usage_logs.ancestry_path. Mirrors the advisory budget
        evaluator so Cost-tab burn-down and the alerts agree."""
        if not hpath:
            return 0.0
        total = (
            db.query(func.coalesce(func.sum(UsageLog.estimated_cost), 0.0))
            .filter(
                UsageLog.tenant_id == tenant_id,
                UsageLog.created_at >= since,
                (UsageLog.ancestry_path == hpath)
                | (UsageLog.ancestry_path.like(hpath + "/%")),
            )
            .scalar()
        )
        return float(total or 0.0)
