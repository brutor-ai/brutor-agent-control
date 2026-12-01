# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's exchange rates, and the price tables converted with them.

A price table (an MCP server's `tool_pricing`, a skill's `pricing`, an agent
card's `task_pricing`) may be declared in any ISO 4217 currency. The gateway
charges, budgets and records in US dollars, so the control plane converts
every declared amount when the table is saved, at the tenant's rate in effect
for the currency, and stores both (`app/services/pricing/_numbers.py`).

* `TenantRates` is the rate book a save converts with: the latest rate per
  currency, read under a shared advisory lock per tenant and currency, so a
  save and a rate change never interleave.
* `normalise_table` validates and converts one table for a save, or raises
  the table's 422 (`tool_pricing_invalid`, `skill_pricing_invalid`,
  `task_pricing_invalid`, with `field` and `problem`; `currency_rate_missing`
  when the tenant has no rate for the currency).
* `set_rate` records a new rate (the old ones are kept) and converts again,
  in the same transaction, every table of the tenant declared in that
  currency. A rate that would put any of their prices out of range, or round
  a priced amount to zero, is refused (422 `currency_rate_refused`, naming
  the table and the field) and nothing changes.

Nothing is fetched from outside: a rate is what an administrator set.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.core.refusal import Refusal
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.currency_rate import CurrencyRate
from app.database.models.mcp_server import MCPServer
from app.services.pricing import _numbers as n
from app.services.pricing import currencies, mcp_pricing, refusal as pricing_refusal, skill_pricing, task_pricing

#: The kinds of price table: (model, column, normaliser, declared view, refusal code).
KIND_MCP_SERVER = "mcp_server"
KIND_SKILL = "skill"
KIND_AGENT_CARD = "agent_card"


@dataclass(frozen=True)
class TableKind:
    kind: str
    model: Any
    column: str
    normalise: Callable[..., Optional[Dict[str, Any]]]
    declared_view: Callable[[Any], Optional[Dict[str, Any]]]
    refusal_code: str


KINDS: Dict[str, TableKind] = {
    KIND_MCP_SERVER: TableKind(
        KIND_MCP_SERVER, MCPServer, "tool_pricing", mcp_pricing.normalise, mcp_pricing.declared_view,
        mcp_pricing.REFUSAL_CODE,
    ),
    KIND_SKILL: TableKind(
        KIND_SKILL, AgentSkill, "pricing", skill_pricing.normalise, skill_pricing.declared_view,
        skill_pricing.REFUSAL_CODE,
    ),
    KIND_AGENT_CARD: TableKind(
        KIND_AGENT_CARD, AgentCard, "task_pricing", task_pricing.normalise, task_pricing.declared_view,
        task_pricing.REFUSAL_CODE,
    ),
}

RATE_INVALID = "currency_rate_invalid"
RATE_REFUSED = "currency_rate_refused"


def _lock(db: Session, tenant_id: str, currency: str, *, exclusive: bool) -> None:
    """Serialise the saves converting with a currency's rate (shared) and a
    change of that rate (exclusive), per tenant, to the end of the transaction."""
    if db.get_bind().dialect.name != "postgresql":
        return
    fn = "pg_advisory_xact_lock" if exclusive else "pg_advisory_xact_lock_shared"
    db.execute(text(f"SELECT {fn}(hashtext(:k))"), {"k": f"currency_rate:{tenant_id}:{currency}"})


def latest(db: Session, tenant_id: str, currency: str) -> Optional[CurrencyRate]:
    return (
        db.query(CurrencyRate)
        .filter(CurrencyRate.tenant_id == tenant_id, CurrencyRate.currency == currency)
        .order_by(CurrencyRate.effective_at.desc())
        .first()
    )


def as_fx(row: CurrencyRate) -> n.FxRate:
    return n.FxRate(row.currency, Decimal(row.usd_per_unit).normalize(), row.id, _aware(row.effective_at))


def _aware(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is not None and moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment


def ceiling_micros() -> int:
    """The installation's ceiling on every tenant's maximum price per call
    (`BRUTOR_TOOL_PRICE_CEILING_USD`), in micro-USD."""
    from app.env_vars import BRUTOR_TOOL_PRICE_CEILING_USD

    usd = BRUTOR_TOOL_PRICE_CEILING_USD.integer()
    return (usd if usd is not None else n.DEFAULT_CEILING_USD) * n.MICROS_PER_USD


def price_limit(db: Session, tenant_id: str) -> n.PriceLimit:
    """The limit `tenant_id`'s prices are saved under: its maximum price per
    call, within the installation's ceiling."""
    from app.database.models.tenant import Tenant

    stored = db.query(Tenant.max_price_per_call_micros).filter(Tenant.id == tenant_id).scalar()
    if stored is None:
        # No such tenant (or no value): nothing may be priced above 0 for it.
        stored = 0
    return n.PriceLimit(int(stored), ceiling_micros())


#: The members of a stored table that hold a price (US dollars).
_PRICE_MEMBERS = frozenset({
    "default_per_call", "per_call", "default_per_read", "per_read", "default_per_get", "per_get",
    "per_invocation", "default_per_task", "per_task",
})


def _stored_prices(value: Any):
    """Every US-dollar price of a stored table, in micro-USD (its `declared`
    member, the amounts as declared, is not one)."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == n.DECLARED:
                continue
            if key in _PRICE_MEMBERS and isinstance(item, (int, float)) and not isinstance(item, bool):
                yield int((Decimal(repr(item)) if isinstance(item, float) else Decimal(item)) * n.MICROS_PER_USD)
            else:
                yield from _stored_prices(item)
    elif isinstance(value, list):
        for item in value:
            yield from _stored_prices(item)


@dataclass
class PriceAbove:
    """A stored price table with a price above a proposed maximum."""

    kind: str
    id: str
    name: Optional[str]
    micros: int

    def as_json(self) -> Dict[str, Any]:
        return {"kind": self.kind, "id": self.id, "name": self.name,
                "usd": n.decimal_of(Decimal(self.micros) / n.MICROS_PER_USD)}


def prices_above(db: Session, tenant_id: str, micros: int) -> List[PriceAbove]:
    """The tenant's price tables whose highest price is above `micros`,
    highest first."""
    out: List[PriceAbove] = []
    for kind, spec in KINDS.items():
        column = getattr(spec.model, spec.column)
        for row in db.query(spec.model).filter(spec.model.tenant_id == tenant_id, column.isnot(None)).all():
            highest = max(_stored_prices(getattr(row, spec.column)), default=0)
            if highest > micros:
                out.append(PriceAbove(kind, row.id, getattr(row, "name", None), highest))
    out.sort(key=lambda p: (-p.micros, p.kind, p.id))
    return out


#: The refusals of a change of the maximum price per call.
PRICE_LIMIT_INVALID = "price_limit_invalid"
PRICE_LIMIT_ABOVE_CEILING = "price_limit_above_ceiling"
PRICE_LIMIT_RAISE_UNCONFIRMED = "price_limit_raise_unconfirmed"
PRICE_LIMIT_BELOW_DECLARED = "price_limit_below_declared_prices"


def price_limit_change(db: Session, tenant: Any, value: Any, *, confirmed: bool) -> Optional[Tuple[int, int]]:
    """Validate a new maximum price per call (`value`, US dollars) for
    `tenant`: from 0 to the ceiling, at most six decimals; a raise only with
    the administrator's confirmation; a lowering not below a stored price.
    Return (before, after) in micro-USD, None when unchanged; raise the
    refusal otherwise. Writes nothing."""
    ceiling = ceiling_micros()
    ceiling_usd = n.decimal_of(Decimal(ceiling) / n.MICROS_PER_USD)
    if value is None or isinstance(value, bool):
        raise Refusal(422, PRICE_LIMIT_INVALID,
                      f"max_price_per_call_usd is a number of US dollars from 0 to {ceiling_usd}")
    try:
        amount = Decimal(str(value)).normalize()
    except Exception:  # noqa: BLE001 - anything that is not a decimal is refused below
        amount = None
    if amount is None or not amount.is_finite() or amount < 0 or n.decimals_of(amount) > 6:
        raise Refusal(422, PRICE_LIMIT_INVALID,
                      f"max_price_per_call_usd is a number of US dollars from 0 to {ceiling_usd}, "
                      "with at most six decimal places")
    after = int(amount * n.MICROS_PER_USD)
    if after > ceiling:
        raise Refusal(422, PRICE_LIMIT_ABOVE_CEILING,
                      f"max_price_per_call_usd is above this installation's ceiling, {ceiling_usd} US dollars "
                      "(BRUTOR_TOOL_PRICE_CEILING_USD)", ceiling_usd=ceiling_usd)
    before = int(tenant.max_price_per_call_micros)
    if after == before:
        return None
    if after > before and not confirmed:
        raise Refusal(409, PRICE_LIMIT_RAISE_UNCONFIRMED,
                      "Raising the maximum price per call lets every price table of this tenant declare "
                      "prices up to the new value: send confirm_price_limit_raise: true to confirm",
                      before_usd=n.decimal_of(Decimal(before) / n.MICROS_PER_USD),
                      after_usd=n.decimal_of(amount))
    if after < before:
        above = prices_above(db, tenant.id, after)
        if above:
            raise Refusal(422, PRICE_LIMIT_BELOW_DECLARED,
                          f"{len(above)} price table(s) declare a price above {n.decimal_of(amount)} US dollars: "
                          "lower or remove those prices first",
                          prices=[p.as_json() for p in above[:20]])
    return before, after


class TenantRates:
    """The rates in effect for one tenant, each read once, under the shared
    lock, and the tenant's price limit."""

    def __init__(self, db: Session, tenant_id: str) -> None:
        self.db = db
        self.tenant_id = tenant_id
        self._seen: Dict[str, Optional[n.FxRate]] = {}
        self.limit = price_limit(db, tenant_id)

    def rate(self, currency: str) -> Optional[n.FxRate]:
        if currency not in self._seen:
            _lock(self.db, self.tenant_id, currency, exclusive=False)
            row = latest(self.db, self.tenant_id, currency)
            self._seen[currency] = as_fx(row) if row is not None else None
        return self._seen[currency]


def normalise_table(db: Session, tenant_id: str, kind: str, value: Any) -> Optional[Dict[str, Any]]:
    """`value`, a price table as declared, in its stored form for `tenant_id`;
    raise the table's 422."""
    spec = KINDS[kind]
    try:
        return spec.normalise(value, TenantRates(db, tenant_id))
    except n.PricingRefused as refused:
        raise pricing_refusal(spec.refusal_code, refused) from None


def declared_view(kind: str, stored: Any) -> Optional[Dict[str, Any]]:
    return KINDS[kind].declared_view(stored)


def declared_currency(stored: Any) -> str:
    """The currency a stored table was declared in."""
    if isinstance(stored, dict) and isinstance(stored.get(n.DECLARED), dict):
        code = stored[n.DECLARED].get("currency")
        if isinstance(code, str):
            return code
    return n.CURRENCY


# ---------------------------------------------------------------------------
# Reading the rates
# ---------------------------------------------------------------------------

def tables_using(db: Session, tenant_id: str, currency: str, *, for_update: bool = False) -> List[Tuple[str, Any]]:
    """(kind, row) of every price table of the tenant declared in `currency`."""
    out: List[Tuple[str, Any]] = []
    for kind, spec in KINDS.items():
        column = getattr(spec.model, spec.column)
        q = db.query(spec.model).filter(spec.model.tenant_id == tenant_id, column.isnot(None))
        if for_update:
            q = q.with_for_update()
        for row in q.order_by(spec.model.id).all():
            if declared_currency(getattr(row, spec.column)) == currency:
                out.append((kind, row))
    return out


def in_use(db: Session, tenant_id: str) -> Dict[str, Dict[str, int]]:
    """Per currency (USD included), how many price tables of each kind are declared in it."""
    counts: Dict[str, Dict[str, int]] = {}
    for kind, spec in KINDS.items():
        column = getattr(spec.model, spec.column)
        for (stored,) in db.query(column).filter(spec.model.tenant_id == tenant_id, column.isnot(None)).all():
            per = counts.setdefault(declared_currency(stored), {k: 0 for k in KINDS})
            per[kind] += 1
    return counts


def current(db: Session, tenant_id: str) -> List[CurrencyRate]:
    """The rate in effect per currency, sorted by currency."""
    newest = (
        db.query(CurrencyRate.currency, func.max(CurrencyRate.effective_at).label("at"))
        .filter(CurrencyRate.tenant_id == tenant_id)
        .group_by(CurrencyRate.currency)
        .subquery()
    )
    return (
        db.query(CurrencyRate)
        .join(newest, (CurrencyRate.currency == newest.c.currency) & (CurrencyRate.effective_at == newest.c.at))
        .filter(CurrencyRate.tenant_id == tenant_id)
        .order_by(CurrencyRate.currency)
        .all()
    )


def history(db: Session, tenant_id: str, currency: str) -> List[CurrencyRate]:
    """Every rate ever set for `currency`, newest first."""
    return (
        db.query(CurrencyRate)
        .filter(CurrencyRate.tenant_id == tenant_id, CurrencyRate.currency == currency)
        .order_by(CurrencyRate.effective_at.desc())
        .all()
    )


# ---------------------------------------------------------------------------
# Setting a rate
# ---------------------------------------------------------------------------

@dataclass
class Renormalised:
    kind: str
    id: str
    name: Optional[str]
    before: Dict[str, Any]
    after: Dict[str, Any]

    def summary(self) -> Dict[str, Any]:
        return {"kind": self.kind, "id": self.id, "name": self.name}


@dataclass
class Refused:
    """A table a rate would not convert: where, and why."""

    kind: str
    id: str
    name: Optional[str]
    before: Dict[str, Any]
    message: str
    field: Optional[str]
    problem: Optional[str]


@dataclass
class SetResult:
    rate: CurrencyRate
    previous: Optional[CurrencyRate]
    renormalised: List[Renormalised] = field(default_factory=list)
    #: A dry run only: every table the rate would refuse (a real change raises at the first).
    refused: List[Refused] = field(default_factory=list)


def check_currency_code(currency: str) -> str:
    """A currency a rate may be set for: a listed ISO 4217 code, not USD."""
    if not currencies.is_currency(currency):
        raise Refusal(
            422, RATE_INVALID,
            f"{currency!r} is not an ISO 4217 currency code in upper case (such as EUR)",
            field="currency", problem="currency_invalid",
        )
    if currency == n.CURRENCY:
        raise Refusal(
            422, RATE_INVALID,
            "USD is the currency every price is charged in: its rate is always 1 and is not set",
            field="currency", problem="currency_is_usd",
        )
    return currency


def set_rate(
    db: Session,
    tenant_id: str,
    currency: str,
    usd_per_unit: Any,
    *,
    source: Optional[str],
    actor: str,
    now: Optional[datetime] = None,
    dry_run: bool = False,
) -> SetResult:
    """Record a new rate for `currency` and convert again every table of the
    tenant declared in it, in the caller's transaction. Raise `Refusal`.

    `dry_run` runs exactly the same conversion, but collects every table the
    rate would refuse instead of raising at the first, and the caller must
    roll the transaction back: the answer is what a real change would do (an
    invalid currency or rate is still a `Refusal`)."""
    check_currency_code(currency)
    try:
        value = n.parse_rate(usd_per_unit)
    except n.PricingRefused as refused:
        raise Refusal(422, RATE_INVALID, refused.message, field=refused.field, problem=refused.problem) from None
    if source is not None:
        source = source.strip()
        if not 1 <= len(source) <= n.MAX_SOURCE_LENGTH:
            raise Refusal(
                422, RATE_INVALID,
                f"source is 1 to {n.MAX_SOURCE_LENGTH} characters, not counting the spaces around it",
                field="source", problem="source_invalid",
            )

    _lock(db, tenant_id, currency, exclusive=True)
    previous = latest(db, tenant_id, currency)
    moment = now or datetime.now(timezone.utc)
    if previous is not None:
        # Rates of one currency take effect in order, whatever two workers' clocks say.
        floor = _aware(previous.effective_at) + timedelta(microseconds=1)
        moment = max(moment, floor)
    row = CurrencyRate(
        id=str(uuid.uuid4()), tenant_id=tenant_id, currency=currency, usd_per_unit=value,
        effective_at=moment, created_by=actor, source=source,
    )
    db.add(row)
    db.flush()

    rates = n.Rates({currency: as_fx(row)}, limit=price_limit(db, tenant_id))
    out = SetResult(row, previous)
    for kind, table_row in tables_using(db, tenant_id, currency, for_update=True):
        spec = KINDS[kind]
        before = getattr(table_row, spec.column)
        declared = spec.declared_view(before)
        try:
            after = spec.normalise(declared, rates)
        except n.PricingRefused as refused:
            name = getattr(table_row, "name", None)
            if dry_run:
                out.refused.append(Refused(
                    kind, table_row.id, name, before,
                    f"At {n.decimal_of(value)} USD per {currency}, the price table of {kind.replace('_', ' ')} "
                    f"'{name or table_row.id}' would be refused: {refused.message}",
                    refused.field, refused.problem,
                ))
                continue
            raise Refusal(
                422, RATE_REFUSED,
                f"At {n.decimal_of(value)} USD per {currency}, the price table of {kind.replace('_', ' ')} "
                f"'{name or table_row.id}' would be refused: {refused.message}",
                currency=currency, table_kind=kind, table_id=table_row.id, table_name=name,
                field=refused.field, problem=refused.problem,
            ) from None
        setattr(table_row, spec.column, after)
        out.renormalised.append(Renormalised(kind, table_row.id, getattr(table_row, "name", None), before, after))
    db.flush()
    return out


__all__ = [
    "KINDS",
    "KIND_AGENT_CARD",
    "KIND_MCP_SERVER",
    "KIND_SKILL",
    "RATE_INVALID",
    "RATE_REFUSED",
    "Refused",
    "Renormalised",
    "SetResult",
    "TenantRates",
    "ceiling_micros",
    "price_limit",
    "price_limit_change",
    "prices_above",
    "check_currency_code",
    "current",
    "declared_currency",
    "declared_view",
    "history",
    "in_use",
    "latest",
    "normalise_table",
    "set_rate",
    "tables_using",
]
