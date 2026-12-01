# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Declared prices in any currency

A price table may be declared in any ISO 4217 currency with a minor unit.
What must hold, for the three tables (an MCP server's, a skill's, an agent
card's):

  * the currency is a listed ISO 4217 code, exactly (upper case); a code
    without a minor unit (XAU), a withdrawn one (HRK) or one naming no
    currency (XXX, XTS) is refused as `currency_invalid`;
  * a currency other than USD needs the tenant's rate, or is refused as
    `currency_rate_missing`;
  * a declared price carries at most four more decimals than the currency's
    minor unit (USD 6, JPY 4, KWD 7, CLF 8), else `too_precise`;
  * every price is converted to US dollars as round_half_even(amount x
    usd_per_unit x 10^6) micro-dollars, in exact decimal arithmetic; above
    $1000 is `out_of_range`, a priced amount that rounds to 0 is
    `rounds_to_zero`;
  * the stored form is the US-dollar table (what the gateway reads) with a
    `declared` member last (currency, rate, the declared amounts mirroring
    exactly the priced members); a US-dollar table has none and is stored as
    before;
  * the stored form reads back to the declared table (`declared_view`), and
    normalising that again at the same rate gives the same stored form;
  * a stored `declared` member that does not mirror the priced members, or
    names USD, or has no rate, makes the whole table unpriced (never a
    guess);
  * resolution answers the US-dollar price and the list price behind it;
  * the contract's form carries the currency and the rate, so a rate change
    moves the contract even when the micros round the same; the diff says
    the rate or the currency changed.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from decimal import Decimal

import pytest

from app.services.ai_system_contract_service import diff_mcp_price_tables
from app.services.pricing import _numbers as n
from app.services.pricing import currencies, mcp_pricing, skill_pricing, task_pricing

AT = datetime(2026, 11, 23, 10, 15, tzinfo=timezone.utc)


def rate(cur: str, value: str, rid: str = "rate-1") -> n.FxRate:
    return n.FxRate(cur, Decimal(value), rid, AT)


RATES = n.Rates({
    "EUR": rate("EUR", "1.0823"),
    "JPY": rate("JPY", "0.0067", "rate-jpy"),
    "KWD": rate("KWD", "3.25", "rate-kwd"),
    "CLF": rate("CLF", "40.5", "rate-clf"),
    "IDR": rate("IDR", "0.000063", "rate-idr"),
})

EUR_TABLE = {
    "currency": "EUR",
    "default_per_call": 0.4,
    "tools": {"screen_entity": {"per_call": 0.37}, "batch_screen": {"per_call": 2.5, "charge_on": "success"},
              "health_probe": {}},
    "resources": {"default_per_read": 0, "uris": [{"pattern": "bureau://reports/{id}", "per_read": 0.05}]},
    "prompts": {"names": {"adverse_media_summary": {"per_get": 0.02}}},
    "source": "Vendor order form, list price",
}


def refused(fn, table, rates=RATES):
    with pytest.raises(n.PricingRefused) as e:
        fn(table, rates)
    return e.value.field, e.value.problem


# --- the currency --------------------------------------------------------------

def test_the_list_is_iso_4217_with_minor_units():
    assert currencies.ISO_4217["USD"] == 2 and currencies.ISO_4217["JPY"] == 0
    assert currencies.ISO_4217["KWD"] == 3 and currencies.ISO_4217["CLF"] == 4
    for gone in ("HRK", "SLL", "ZWL", "ANG", "XAU", "XAG", "XDR", "XTS", "XXX", "usd", "Eur", "", "US"):
        assert not currencies.is_currency(gone), gone
    assert all(len(c) == 3 and c.isupper() for c in currencies.ISO_4217)
    listed = currencies.listed()
    assert [c["code"] for c in listed] == sorted(currencies.ISO_4217)
    assert {"code": "JPY", "minor_unit": 0, "max_decimals": 4} in listed


@pytest.mark.parametrize("code", ["eur", "EURO", "XAU", "XXX", "HRK", 978, None, True])
def test_a_currency_that_is_not_a_listed_code_is_refused(code):
    table = {"currency": code, "default_per_call": 0.1}
    assert refused(mcp_pricing.normalise, table) == ("currency", n.CURRENCY_INVALID)
    assert refused(skill_pricing.normalise, {"currency": code, "per_invocation": 0.1}) == (
        "currency", n.CURRENCY_INVALID)
    assert refused(task_pricing.normalise, {"currency": code, "default_per_task": 0.1}) == (
        "currency", n.CURRENCY_INVALID)


def test_a_currency_without_a_rate_is_refused_and_named():
    table = {"currency": "GBP", "default_per_call": 0.1}
    with pytest.raises(n.PricingRefused) as e:
        mcp_pricing.normalise(table, RATES)
    assert (e.value.field, e.value.problem) == ("currency", n.CURRENCY_RATE_MISSING)
    assert "GBP" in e.value.message
    # Without any rate book, every currency but USD is missing its rate.
    assert refused(mcp_pricing.normalise, {"currency": "EUR", "default_per_call": 0.1}, None) == (
        "currency", n.CURRENCY_RATE_MISSING)


def test_usd_needs_no_rate_and_is_stored_as_before():
    table = {"currency": "USD", "default_per_call": 0.4, "tools": {"a": {"per_call": 0.1}}}
    stored = mcp_pricing.normalise(table)
    assert stored == {"currency": "USD", "default_per_call": 0.4, "tools": {"a": {"per_call": 0.1}}}
    assert n.DECLARED not in stored
    assert mcp_pricing.declared_view(stored) == stored


# --- minor units -------------------------------------------------------------

@pytest.mark.parametrize(
    ("cur", "ok", "too_precise"),
    [
        ("EUR", 0.123456, 0.1234567),
        ("JPY", 65.1234, 65.12345),
        ("KWD", 0.1234567, 0.12345678),
        ("CLF", 0.00123456, 0.001234567),
        ("USD", 0.000001, 0.0000001),
    ],
)
def test_a_price_carries_four_more_decimals_than_its_minor_unit(cur, ok, too_precise):
    assert mcp_pricing.normalise({"currency": cur, "default_per_call": ok}, RATES) is not None
    assert refused(mcp_pricing.normalise, {"currency": cur, "default_per_call": too_precise}) == (
        "default_per_call", n.TOO_PRECISE)


def test_trailing_zeros_are_not_decimals():
    stored = mcp_pricing.normalise({"currency": "JPY", "default_per_call": 65.10000}, RATES)
    assert stored[n.DECLARED]["default_per_call"] == "65.1"


# --- the conversion ------------------------------------------------------------

def test_every_price_is_converted_half_even_to_the_micro_dollar():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    assert stored["currency"] == "USD"
    assert stored["default_per_call"] == 0.43292           # 0.4 x 1.0823 = 0.43292
    assert stored["tools"]["screen_entity"] == {"per_call": 0.400451}   # 0.400451 exactly
    assert stored["tools"]["batch_screen"] == {"per_call": 2.70575, "charge_on": "success"}
    assert stored["tools"]["health_probe"] == {}
    assert stored["resources"] == {"default_per_read": 0,
                                   "uris": [{"pattern": "bureau://reports/{id}", "per_read": 0.054115}]}
    assert stored["prompts"] == {"names": {"adverse_media_summary": {"per_get": 0.021646}}}


def test_the_conversion_is_exact_decimal_arithmetic():
    # 0.1 x 3 in binary floating point is 0.30000000000000004; here it is 0.3.
    stored = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 0.1}, n.Rates({"EUR": rate("EUR", "3")}))
    assert stored["default_per_call"] == 0.3
    # 0.008 IDR at 0.000063 is 0.504 micro-dollar: above half, one micro.
    assert mcp_pricing.normalise({"currency": "IDR", "default_per_call": 0.008}, RATES)["default_per_call"] == 0.000001


@pytest.mark.parametrize(
    ("usd_per_unit", "amount", "micros"),
    [
        ("0.5", 0.000001, None),   # 0.5 micro: a tie at 0 → rounds to zero → refused
        ("0.5", 0.000003, 2),      # 1.5 → 2
        ("0.5", 0.000005, 2),      # 2.5 → 2
        ("0.5", 0.000007, 4),      # 3.5 → 4
        ("1.5", 0.000001, 2),      # 1.5 → 2
        ("2.5", 0.000001, 2),      # 2.5 → 2
        ("0.25", 0.000002, None),  # 0.5 → 0 → refused
        ("0.75", 0.000002, 2),     # 1.5 → 2
    ],
)
def test_ties_round_to_the_even_micro(usd_per_unit, amount, micros):
    rates = n.Rates({"EUR": rate("EUR", usd_per_unit)})
    table = {"currency": "EUR", "default_per_call": amount}
    if micros is None:
        assert refused(mcp_pricing.normalise, table, rates) == ("default_per_call", n.ROUNDS_TO_ZERO)
        return
    stored = mcp_pricing.normalise(table, rates)
    assert round(Decimal(repr(stored["default_per_call"])) * 1_000_000) == micros


def test_zero_stays_declared_free_whatever_the_rate():
    stored = mcp_pricing.normalise({"currency": "IDR", "default_per_call": 0}, RATES)
    assert stored["default_per_call"] == 0
    assert stored[n.DECLARED]["default_per_call"] == "0"


def test_a_priced_amount_that_rounds_to_zero_is_refused():
    with pytest.raises(n.PricingRefused) as e:
        mcp_pricing.normalise({"currency": "IDR", "tools": {"t": {"per_call": 0.007}}}, RATES)
    assert (e.value.field, e.value.problem) == ("tools.t.per_call", n.ROUNDS_TO_ZERO)


def test_the_bound_is_1000_us_dollars_after_conversion():
    # 1000 / 3.25 = 307.6923076... KWD: 307.6923076 is under, 307.6923077 over.
    assert mcp_pricing.normalise({"currency": "KWD", "default_per_call": 307.6923076}, RATES) is not None
    with pytest.raises(n.PricingRefused) as e:
        mcp_pricing.normalise({"currency": "KWD", "default_per_call": 307.6923077}, RATES)
    assert e.value.problem == n.ABOVE_PRICE_LIMIT and "KWD 307.6923077" in e.value.message
    # USD: $1000 exactly (the tenant's default maximum), and one micro over.
    assert mcp_pricing.normalise({"currency": "USD", "default_per_call": 1000}) is not None
    assert refused(mcp_pricing.normalise, {"currency": "USD", "default_per_call": 1000.000001}, None)[1] == (
        n.ABOVE_PRICE_LIMIT)
    # A huge amount is out of range before any multiplication.
    assert refused(mcp_pricing.normalise, {"currency": "IDR", "default_per_call": 1e300})[1] == n.OUT_OF_RANGE
    assert refused(mcp_pricing.normalise, {"currency": "EUR", "default_per_call": -0.01})[1] == n.OUT_OF_RANGE


# --- the stored form -------------------------------------------------------------

def test_the_declared_member_is_last_and_mirrors_the_priced_members():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    assert list(stored)[-1] == n.DECLARED
    assert stored[n.DECLARED] == {
        "currency": "EUR",
        "rate": {"id": "rate-1", "usd_per_unit": "1.0823", "effective_at": "2026-11-23T10:15:00.000000Z"},
        "default_per_call": "0.4",
        "tools": {"batch_screen": "2.5", "screen_entity": "0.37"},
        "resources": {"default_per_read": "0", "uris": {"bureau://reports/{id}": "0.05"}},
        "prompts": {"names": {"adverse_media_summary": "0.02"}},
    }


def test_the_declared_view_round_trips():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    view = mcp_pricing.declared_view(stored)
    assert view["currency"] == "EUR" and n.DECLARED not in view
    assert view["tools"]["screen_entity"] == {"per_call": 0.37}
    assert mcp_pricing.normalise(view, RATES) == stored
    for module, table in (
        (skill_pricing, {"currency": "JPY", "per_invocation": 65, "charge_on": "success", "source": "x"}),
        (task_pricing, {"currency": "EUR", "default_per_task": 0.5, "skills": {"a": {"per_task": 1.2}, "b": {}}}),
    ):
        stored = module.normalise(table, RATES)
        assert module.declared_view(stored)["currency"] == table["currency"]
        assert module.normalise(module.declared_view(stored), RATES) == stored


def test_a_stored_table_is_refused_as_input():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    assert refused(mcp_pricing.normalise, stored) == ("declared", n.UNKNOWN_MEMBER)


def _broken(edit):
    stored = copy.deepcopy(mcp_pricing.normalise(EUR_TABLE, RATES))
    edit(stored)
    return stored


@pytest.mark.parametrize(
    "edit",
    [
        lambda s: s[n.DECLARED].update(currency="USD"),
        lambda s: s[n.DECLARED].update(currency="eur"),
        lambda s: s[n.DECLARED].pop("rate"),
        lambda s: s[n.DECLARED]["rate"].update(usd_per_unit="0"),
        lambda s: s[n.DECLARED]["rate"].update(usd_per_unit=1.0823),
        lambda s: s[n.DECLARED]["rate"].pop("id"),
        lambda s: s[n.DECLARED]["rate"].update(effective_at="yesterday"),
        lambda s: s[n.DECLARED]["tools"].pop("screen_entity"),             # a priced member without its amount
        lambda s: s[n.DECLARED]["tools"].update(health_probe="0.1"),       # an amount for an unpriced entry
        lambda s: s[n.DECLARED].update(source="x"),                        # an amount for a member that is no price
        lambda s: s[n.DECLARED]["tools"].update(screen_entity=0.37),       # a number, not a string
        lambda s: s[n.DECLARED]["tools"].update(screen_entity="-0.37"),
        lambda s: s[n.DECLARED]["tools"].update(screen_entity="0.1234567"),  # past EUR's decimals
        lambda s: s.update(declared="EUR"),
        lambda s: s.update(currency="EUR"),                                 # the body must be US dollars
    ],
)
def test_a_declared_member_that_does_not_mirror_the_table_prices_nothing(edit):
    stored = _broken(edit)
    assert mcp_pricing.read_stored(stored) is None
    assert mcp_pricing.resolve_tool(stored, "screen_entity") is None
    assert mcp_pricing.closure_form(stored) is None


# --- resolution and the contract -------------------------------------------------

def test_resolution_answers_the_dollars_and_the_list_price():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    price = mcp_pricing.resolve_tool(stored, "screen_entity")
    assert (price.micros, price.charge_on) == (400451, "dispatch")
    assert price.list.as_json() == {"currency": "EUR", "amount": "0.37", "usd_per_unit": "1.0823"}
    default = mcp_pricing.resolve_tool(stored, "anything")
    assert (default.micros, default.list.amount) == (432920, Decimal("0.4"))
    read, pattern = mcp_pricing.resolve_resource(stored, "bureau://reports/9")
    assert (read.micros, read.list.amount, pattern) == (54115, Decimal("0.05"), "bureau://reports/{id}")
    assert mcp_pricing.resolve_tool(stored, "health_probe") is None
    skill = skill_pricing.resolve_skill(skill_pricing.normalise({"currency": "JPY", "per_invocation": 65}, RATES))
    assert (skill.micros, skill.list.as_json()) == (435500, {"currency": "JPY", "amount": "65", "usd_per_unit": "0.0067"})
    usd = mcp_pricing.resolve_tool({"currency": "USD", "default_per_call": 0.4}, "x")
    assert usd.list.as_json() == {"currency": "USD", "amount": "0.4", "usd_per_unit": "1"}


def test_the_contract_carries_the_currency_and_the_rate():
    stored = mcp_pricing.normalise(EUR_TABLE, RATES)
    form = mcp_pricing.closure_form(stored)
    assert form["declared"]["currency"] == "EUR" and form["declared"]["usd_per_unit"] == "1.0823"
    assert form["declared"]["amounts"]["tools"]["screen_entity"] == "0.37"
    virtual = mcp_pricing.closure_form(stored, only_tools=["screen_entity"])
    assert virtual["declared"] == {"currency": "EUR", "usd_per_unit": "1.0823"}
    usd = mcp_pricing.closure_form(mcp_pricing.normalise({"currency": "USD", "default_per_call": 0.4}))
    assert "declared" not in usd


def test_a_rate_change_that_rounds_the_same_still_moves_the_contract_and_the_diff_says_so():
    a = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1}, n.Rates({"EUR": rate("EUR", "1.08")}))
    # 1.0800000001 x 1 = 1.0800000001 USD → still 1080000 micros.
    b = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1},
                              n.Rates({"EUR": rate("EUR", "1.0800000001", "rate-2")}))
    assert a["default_per_call"] == b["default_per_call"]
    assert mcp_pricing.closure_form(a) != mcp_pricing.closure_form(b)
    entries = diff_mcp_price_tables(a, b, "bureau")
    assert [(e["bucket"], e["kind"], e["field"], e["from"], e["to"]) for e in entries] == [
        ("changed", "tool_pricing_rate_changed", "tool_pricing.usd_per_unit", "1.08", "1.0800000001"),
    ]


def test_a_rate_rise_raises_every_price_and_a_currency_change_is_said():
    low = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1}, n.Rates({"EUR": rate("EUR", "1.08")}))
    high = mcp_pricing.normalise({"currency": "EUR", "default_per_call": 1}, n.Rates({"EUR": rate("EUR", "1.1")}))
    kinds = [(e["bucket"], e["kind"]) for e in diff_mcp_price_tables(low, high)]
    assert kinds == [("narrowed", "tool_price_raised"), ("changed", "tool_pricing_rate_changed")]
    kinds = [(e["bucket"], e["kind"]) for e in diff_mcp_price_tables(high, low)]
    assert kinds == [("widened", "tool_price_lowered"), ("changed", "tool_pricing_rate_changed")]
    usd = mcp_pricing.normalise({"currency": "USD", "default_per_call": 1.1})
    entries = diff_mcp_price_tables(usd, high)
    assert [(e["kind"], e["from"], e["to"]) for e in entries] == [("tool_pricing_currency_changed", "USD", "EUR")]
    # A table added or removed is said by its prices only.
    assert {e["kind"] for e in diff_mcp_price_tables(None, high)} == {"tool_price_added"}


# --- rates -----------------------------------------------------------------------

@pytest.mark.parametrize(
    ("value", "ok"),
    [("1.0823", "1.0823"), ("0.000000000000000001", "0.000000000000000001"), ("1000000", "1000000"),
     (1.5, "1.5"), (2, "2"), ("1.080000", "1.08"),
     ("0", None), ("-1", None), ("1e3", None), ("1,08", None), ("", None), (" ", None), (".5", None),
     ("1000000.000000000000000001", None), ("0.0000000000000000001", None), (True, None), (None, None),
     ("NaN", None), ("Infinity", None)],
)
def test_a_rate(value, ok):
    if ok is None:
        with pytest.raises(n.PricingRefused):
            n.parse_rate(value)
    else:
        assert n.decimal_of(n.parse_rate(value)) == ok
