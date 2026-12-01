# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill's price (`agent_skills.pricing`): what one invocation of the skill
costs, whatever the number of scripts it runs, declared in any ISO 4217
currency and stored in US dollars (`_numbers`).

    {"currency": "USD", "per_invocation": 0.15, "charge_on": "success", "source": "Sanctions API metered at $0.15 per lookup"}

`charge_on` is `dispatch` (the default, not stored: charged when the skill
runs, whatever it answers) or `success` (charged only when it succeeds).

The price belongs to the skill, not to one of its published versions: a price
change never republishes the skill. A table without `per_invocation` prices
nothing and is stored as NULL. Calls a skill's scripts make through the
gateway are priced on their own, each at its own price.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from app.services.pricing import _numbers as n

REFUSAL_CODE = "skill_pricing_invalid"

#: The price of every skill Brutor ships: declared free by the platform, so a
#: system that requires prices can run them, and the run ledger counts their
#: invocations as priced at 0. An operator may set another price.
BUILT_IN_PRICING = {
    "currency": "USD",
    "per_invocation": 0,
    "source": "Built-in skill shipped by Brutor: declared free",
}

MEMBERS = ("currency", "per_invocation", n.CHARGE_ON, "source")


KEY = "per_invocation"


def _read(table: Any, rates: Optional[n.RateBook] = None) -> Optional[Dict[str, Any]]:
    if table is None:
        return None
    table = n.check_object(table, "", n.NOT_AN_OBJECT, "pricing")
    n.check_members(table, MEMBERS, "", n.UNKNOWN_MEMBER, "pricing")
    conv = n.check_currency(table, rates)
    price = n.micros(table["per_invocation"], "per_invocation", conv) if "per_invocation" in table else None
    when = n.charge_on(table, "", "per_invocation")
    source = n.check_source(table)
    if price is None:
        return None
    return {"micros": price, "charge_on": when, "source": source, "conv": conv}


def _read_stored(stored: Any) -> Optional[Dict[str, Any]]:
    """A stored price (US dollars, with `declared` for another currency);
    raise `PricingRefused`."""
    body, conv, mirror = n.split_stored(stored)
    read = _read(body, n.STORED)
    if read is None or conv is None:
        if conv is not None:
            raise n.refuse(n.DECLARED, n.DECLARED_INVALID, "declared names a price that is not there")
        return read
    n.mirror_amounts(mirror, {KEY: KEY}, conv)
    read["conv"] = conv
    return read


def _form(read: Dict[str, Any], *, as_declared: bool) -> Dict[str, Any]:
    conv: n.Conversion = read["conv"]
    if as_declared and not conv.is_usd:
        amount = n.decimal_of(conv.declared[KEY])
        out: Dict[str, Any] = {"currency": conv.currency,
                               "per_invocation": int(amount) if "." not in amount else float(amount)}
    else:
        out = {"currency": n.CURRENCY, "per_invocation": n.json_number(read["micros"])}
    if read["charge_on"] is not None:
        out[n.CHARGE_ON] = read["charge_on"]
    if read["source"] is not None:
        out["source"] = read["source"]
    if not as_declared:
        block = conv.declared_block({KEY: conv.amount(KEY)} if not conv.is_usd else {})
        if block is not None:
            out[n.DECLARED] = block
    return out


def normalise(table: Any, rates: Optional[n.RateBook] = None) -> Optional[Dict[str, Any]]:
    """The stored form of a skill's price table, declared in its currency and
    converted at `rates`; raise `PricingRefused`."""
    read = _read(table, rates)
    return _form(read, as_declared=False) if read is not None else None


def declared_view(stored: Any) -> Optional[Dict[str, Any]]:
    """A stored price as it was declared (its currency and amount)."""
    try:
        read = _read_stored(stored)
    except n.PricingRefused:
        return None
    return _form(read, as_declared=True) if read is not None else None


def resolve_skill(table: Any) -> Optional[n.Price]:
    """The price of one invocation; None = unpriced (also for a table the
    rules refuse: never 0 by accident)."""
    try:
        read = _read_stored(table)
    except n.PricingRefused:
        return None
    return n.Price.of((read["micros"], read["charge_on"]), read["conv"], KEY) if read is not None else None


def closure_form(stored: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """The price as an AI System's contract carries it; None when unpriced."""
    try:
        read = _read_stored(stored)
    except n.PricingRefused:
        return None
    if read is None:
        return None
    out: Dict[str, Any] = {"per_invocation_micros": read["micros"], "source": read["source"]}
    if read["charge_on"] is not None:
        # When the price is charged is part of what it means; absent at the
        # default, so a price charged at dispatch keeps its form.
        out[n.CHARGE_ON] = read["charge_on"]
    conv: n.Conversion = read["conv"]
    if not conv.is_usd:
        out["declared"] = {"currency": conv.currency, "usd_per_unit": conv.rate.usd_per_unit_text,
                           "amounts": {KEY: conv.amount(KEY)}}
    return out
