# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rules every price table shares: one refusal, one currency rule, one
number rule, one name rule, one `source` rule.

A table is declared in one ISO 4217 currency (`currencies.py`). A price is a
JSON number in that currency, never a boolean or a string, finite, at least
0, with at most four decimal places more than the currency's minor unit
(USD six: a micro-dollar). The gateway charges, budgets and records in US
dollars, so every declared price is converted when the table is saved, at
the tenant's exchange rate in effect for the currency (`FxRate`; a table in
US dollars is at rate 1): the US-dollar value is

    usd_micros = round_half_even(amount x usd_per_unit x 10^6)

in exact decimal arithmetic, at most 1000 US dollars, and never 0 for a
price above 0 (a priced item never becomes free by rounding). Every price is
carried inside the control plane as that integer (`micros`) and written back
as the shortest decimal that names it.

# The stored form

The stored table has the shape of the declared one with `currency` "USD"
and every price its US-dollar value: the form the gateway reads, whatever
the currency the table was declared in. A table declared in another
currency also carries, as its last member, `declared`: the currency, the
rate it was converted at (`id`, `usd_per_unit`, `effective_at`) and one
declared amount (a decimal string) per priced member, at the same place
(`declared_block`). A table in US dollars carries no `declared`.

A refusal names the JSON path of the value it refuses (`field`: members
joined by `.`, array positions as `[i]`, the empty string for the whole
value) and what is wrong with it (`problem`). The first problem found is the
one answered; nothing after it is checked.
"""

from __future__ import annotations

import math
import unicodedata
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime, timezone
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Protocol, Tuple

from app.services.pricing import currencies

#: The currency of every stored price and every cost term.
CURRENCY = currencies.BILLING_CURRENCY

MICROS_PER_USD = 1_000_000

#: Exact arithmetic for conversions: far more digits than any amount, rate
#: and scale together carry.
_EXACT = Context(prec=120)

#: A declared amount above this many units of any currency is out of range
#: before it is converted (no rate brings it under the US-dollar bound).
MAX_DECLARED_UNITS = Decimal(10) ** 15

#: Member of a stored table declared in another currency than US dollars.
DECLARED = "declared"

#: A tenant's maximum price per call (`tenants.max_price_per_call_micros`)
#: until its administrator changes it: 1000 US dollars. It bounds a typo
#: (400 for 0.40) without refusing a real API's price.
DEFAULT_PRICE_LIMIT_MICROS = 1000 * MICROS_PER_USD

#: The installation's ceiling on every tenant's maximum
#: (`BRUTOR_TOOL_PRICE_CEILING_USD`) when it is not set: 100 000 US dollars.
DEFAULT_CEILING_USD = 100_000
DEFAULT_CEILING_MICROS = DEFAULT_CEILING_USD * MICROS_PER_USD

#: The highest ceiling the variable may set: one billion US dollars (a price
#: in micro-USD stays far inside a 64-bit integer).
MAX_CEILING_USD = 1_000_000_000


@dataclass(frozen=True)
class PriceLimit:
    """The highest price one call, read, get, invocation or task may have,
    in micro-USD after conversion: the tenant's maximum price per call,
    within the installation's ceiling."""

    tenant_micros: int = DEFAULT_PRICE_LIMIT_MICROS
    ceiling_micros: int = DEFAULT_CEILING_MICROS

    @property
    def effective_micros(self) -> int:
        return min(self.tenant_micros, self.ceiling_micros)

    def admits(self, price_micros: int) -> bool:
        return 0 <= price_micros <= self.effective_micros


DEFAULT_PRICE_LIMIT = PriceLimit()

#: What a STORED table is read under: any price a ceiling could have let
#: through. A stored price is judged against the tenant's maximum when the
#: table is saved and when a call is admitted, never when it is read.
STORED_LIMIT = PriceLimit(MAX_CEILING_USD * MICROS_PER_USD, MAX_CEILING_USD * MICROS_PER_USD)

#: Entries per map (tools, prompts, card skills) and patterns per server.
MAX_ENTRIES = 500

#: A tool, prompt or card skill name: 1 to 128 characters, no control character.
MAX_NAME_LENGTH = 128

#: The operator's note on where a price comes from, after trimming.
MAX_SOURCE_LENGTH = 500

#: How many undiscovered names a response reports per list.
MAX_REPORTED_UNKNOWN = 50

#: When an entry's price is charged: when the call is dispatched upstream,
#: whatever it answers (the default), or only when it answers without an
#: error. The default is not stored, so a table has one stored form.
CHARGE_ON_DISPATCH = "dispatch"
CHARGE_ON_SUCCESS = "success"
CHARGE_ON_VALUES = (CHARGE_ON_DISPATCH, CHARGE_ON_SUCCESS)
CHARGE_ON = "charge_on"

# `problem` values shared by every table.
NOT_AN_OBJECT = "not_an_object"
UNKNOWN_MEMBER = "unknown_member"
CURRENCY_INVALID = "currency_invalid"
CURRENCY_RATE_MISSING = "currency_rate_missing"
NOT_A_NUMBER = "not_a_number"
OUT_OF_RANGE = "out_of_range"
ABOVE_PRICE_LIMIT = "above_price_limit"
TOO_PRECISE = "too_precise"
ROUNDS_TO_ZERO = "rounds_to_zero"
DECLARED_INVALID = "declared_invalid"
SOURCE_INVALID = "source_invalid"
CHARGE_ON_INVALID = "charge_on_invalid"
CHARGE_ON_WITHOUT_PRICE = "charge_on_without_price"


class PricingRefused(ValueError):
    """A price table the control plane does not store."""

    def __init__(self, field: str, problem: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.problem = problem
        self.message = message


def refuse(field: str, problem: str, message: str) -> PricingRefused:
    return PricingRefused(field, problem, message)


def join(path: str, member: str) -> str:
    """The JSON path of `member` inside `path`."""
    return f"{path}.{member}" if path else member


def at(path: str, index: int) -> str:
    return f"{path}[{index}]"


def micros(value: Any, field: str, conv: Optional["Conversion"] = None, *, key: Optional[str] = None) -> int:
    """`value`, a price declared in `conv`'s currency (US dollars when none),
    as an integer of micro-USD, or the refusal of rules 4 to 6. The declared
    amount is recorded on `conv` under `key` (default: `field`)."""
    conv = conv or USD_CONVERSION
    cur = conv.currency
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise refuse(field, NOT_A_NUMBER, f"{field} is a price: a JSON number of {conv.unit_name}")
    if isinstance(value, float) and not math.isfinite(value):
        raise refuse(field, NOT_A_NUMBER, f"{field} is a price: a finite JSON number of {conv.unit_name}")
    try:
        # repr() is the shortest decimal that reads back as this float: the
        # number as it was written in the request.
        amount = Decimal(repr(value)) if isinstance(value, float) else Decimal(value)
    except InvalidOperation:  # pragma: no cover - every finite float has a repr
        raise refuse(field, NOT_A_NUMBER, f"{field} is not a number") from None
    limit = conv.limit
    ceiling = f"a price is from 0 to {decimal_of(Decimal(limit.ceiling_micros) / MICROS_PER_USD)} US dollars"
    if amount < 0 or amount > MAX_DECLARED_UNITS:
        raise refuse(field, OUT_OF_RANGE, f"{field} is out of range: {ceiling}")
    exact = _EXACT.multiply(_EXACT.multiply(amount, conv.rate.usd_per_unit), Decimal(MICROS_PER_USD))
    converted = ("" if conv.is_usd else f" ({cur} {decimal_of(amount)} is ${decimal_of(exact / MICROS_PER_USD)} "
                                        f"at {conv.rate.usd_per_unit_text} USD per {cur})")
    if exact > limit.ceiling_micros:
        raise refuse(field, OUT_OF_RANGE, f"{field} is out of range: {ceiling} (this installation's ceiling)"
                     + converted)
    if exact > limit.tenant_micros:
        raise refuse(
            field, ABOVE_PRICE_LIMIT,
            f"{field} is above this tenant's maximum price per call, "
            f"{decimal_of(Decimal(limit.tenant_micros) / MICROS_PER_USD)} US dollars{converted}: "
            "an administrator may raise it in Settings",
        )
    places = currencies.max_decimals(cur)
    if decimals_of(amount) > places:
        raise refuse(
            field, TOO_PRECISE,
            f"{field} has more than six decimal places: a price is a whole number of micro-dollars"
            if conv.is_usd else
            f"{field} has more than {places} decimal places: a price in {cur} has at most {places}",
        )
    out = int(exact.quantize(Decimal(1), rounding=ROUND_HALF_EVEN, context=_EXACT))
    if out == 0 and amount > 0:
        raise refuse(
            field, ROUNDS_TO_ZERO,
            f"{field} is {cur} {decimal_of(amount)}, less than half a micro-dollar at "
            f"{conv.rate.usd_per_unit_text} USD per {cur}: a priced item cannot become free by rounding",
        )
    conv.declared[key or field] = amount
    return out


def decimals_of(amount: Decimal) -> int:
    """How many decimal places `amount` really has (trailing zeros not counted)."""
    exp = amount.normalize(context=_EXACT).as_tuple().exponent
    return -exp if isinstance(exp, int) and exp < 0 else 0


def decimal_of(amount: Decimal) -> str:
    """The shortest exact decimal text of `amount` (`"0.37"`, `"0"`, `"1000"`), no exponent."""
    return format(amount.normalize(context=_EXACT), "f")


def decimal_text(amount_micros: int) -> str:
    """The shortest decimal string of `amount_micros` / 10^6 (`"0.4"`, `"0"`, `"1000"`)."""
    text = format((Decimal(amount_micros) / MICROS_PER_USD).normalize(), "f")
    return text


def json_number(amount_micros: int) -> Any:
    """The JSON number a normalised table stores for a price: an integer when
    whole, else the shortest float that reads back as the same micros."""
    if amount_micros % MICROS_PER_USD == 0:
        return amount_micros // MICROS_PER_USD
    return float(decimal_text(amount_micros))


def dollars(amount_micros: Optional[int]) -> str:
    """A price for a sentence: `$0.4`, `$0`; `unpriced` for none."""
    return "unpriced" if amount_micros is None else f"${decimal_text(amount_micros)}"


def check_object(value: Any, field: str, problem: str, what: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise refuse(field, problem, f"{what} is a JSON object")
    return value


def check_members(
    value: Mapping[str, Any], allowed: Tuple[str, ...], path: str, problem: str, what: str,
) -> None:
    for member in value:
        if member not in allowed:
            where = join(path, member)
            raise refuse(
                where, problem,
                f"{where} is not a member of {what}: its members are {', '.join(allowed)}",
            )


def check_currency(table: Mapping[str, Any], rates: Optional["RateBook"] = None) -> "Conversion":
    """Rule 3: the table's currency, an ISO 4217 code, and the rate it is
    converted at (US dollars: 1; another currency: the tenant's rate in
    effect, or the refusal that there is none)."""
    code = table.get("currency")
    if not currencies.is_currency(code):
        raise refuse(
            "currency", CURRENCY_INVALID,
            'currency is required: an ISO 4217 currency code in upper case, such as "USD" or "EUR"',
        )
    book = rates or NO_RATES
    if code == CURRENCY:
        return Conversion(CURRENCY, USD_RATE, limit=book.limit)
    rate = book.rate(code)
    if rate is None:
        raise refuse(
            "currency", CURRENCY_RATE_MISSING,
            f"currency is {code}, and this tenant has no exchange rate for {code}: set one "
            f"(US dollars per {code}) before declaring prices in it",
        )
    return Conversion(code, rate, limit=book.limit)


# ---------------------------------------------------------------------------
# Exchange rates and the conversion of one table
# ---------------------------------------------------------------------------

#: A rate: at most this many decimal places, above 0, at most this many US
#: dollars per unit (the column is NUMERIC(30, 18)).
RATE_MAX_DECIMALS = 18
RATE_MAX = Decimal(1_000_000)


@dataclass(frozen=True)
class FxRate:
    """US dollars per one unit of `currency`, from `effective_at` on (`id`
    names the stored rate; both are None for US dollars, always 1)."""

    currency: str
    usd_per_unit: Decimal
    id: Optional[str] = None
    effective_at: Optional[datetime] = None

    @property
    def usd_per_unit_text(self) -> str:
        return decimal_of(self.usd_per_unit)

    def as_json(self) -> Dict[str, Any]:
        """The rate as a stored table names it."""
        return {
            "id": self.id,
            "usd_per_unit": self.usd_per_unit_text,
            "effective_at": instant_text(self.effective_at),
        }


def instant_text(moment: Optional[datetime]) -> Optional[str]:
    """RFC 3339 in UTC with microseconds and `Z` (`2026-11-23T10:15:00.123456Z`)."""
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


USD_RATE = FxRate(CURRENCY, Decimal(1))


class RateBook(Protocol):
    """A tenant's rates, and the price limit its tables are saved under."""

    limit: "PriceLimit"

    def rate(self, currency: str) -> Optional[FxRate]: ...


class Rates:
    """A fixed set of rates (tests, previews, the fixture, a rate change),
    under `limit` (the defaults when none is given)."""

    def __init__(self, rates: Optional[Mapping[str, FxRate]] = None,
                 limit: Optional["PriceLimit"] = None) -> None:
        self._rates = dict(rates or {})
        self.limit = limit or DEFAULT_PRICE_LIMIT

    def rate(self, currency: str) -> Optional[FxRate]:
        return self._rates.get(currency)


NO_RATES = Rates()

#: The rate book a stored table's US-dollar body is read with.
STORED = Rates(limit=STORED_LIMIT)


def parse_rate(value: Any, field: str = "usd_per_unit") -> Decimal:
    """A rate as a request states it (a decimal string, or a JSON number):
    above 0, at most 18 decimal places, at most 1 000 000. Raise
    `PricingRefused` (`rate_invalid`)."""
    problem = "rate_invalid"
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise refuse(field, problem, f"{field} is a decimal number of US dollars per unit, best as a string")
    try:
        text_ = value.strip() if isinstance(value, str) else repr(value) if isinstance(value, float) else str(value)
        if isinstance(value, str) and (not text_ or any(c not in "0123456789." for c in text_) or text_.count(".") > 1
                                       or text_.startswith(".") or text_.endswith(".")):
            raise InvalidOperation
        rate = Decimal(text_)
    except (InvalidOperation, ValueError):
        raise refuse(field, problem, f"{field} is a plain decimal number such as \"1.0823\"") from None
    if not rate.is_finite() or rate <= 0 or rate > RATE_MAX:
        raise refuse(field, problem, f"{field} is above 0 and at most {RATE_MAX} US dollars per unit")
    if decimals_of(rate) > RATE_MAX_DECIMALS:
        raise refuse(field, problem, f"{field} has at most {RATE_MAX_DECIMALS} decimal places")
    return rate.normalize(context=_EXACT)


@dataclass
class Conversion:
    """The currency a table is declared in, the rate it is converted at, and
    the declared amount of every price read, by its key."""

    currency: str
    rate: FxRate
    declared: Dict[str, Decimal] = dataclass_field(default_factory=dict)
    #: The limit every price of the table is checked against.
    limit: PriceLimit = DEFAULT_PRICE_LIMIT

    @property
    def is_usd(self) -> bool:
        return self.currency == CURRENCY

    @property
    def unit_name(self) -> str:
        return "US dollars" if self.is_usd else self.currency

    def listing(self, key: str, micros_value: int) -> "ListPrice":
        """The list price behind the price stored under `key`."""
        if self.is_usd:
            return ListPrice(CURRENCY, Decimal(micros_value) / MICROS_PER_USD, Decimal(1))
        return ListPrice(self.currency, self.declared[key], self.rate.usd_per_unit)

    def declared_block(self, mirror: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The `declared` member of a stored table (None for US dollars):
        currency, rate, then `mirror` (the declared amounts, as decimal
        strings, at the places of the priced members)."""
        if self.is_usd:
            return None
        return {"currency": self.currency, "rate": self.rate.as_json(), **mirror}

    def amount(self, key: str) -> str:
        return decimal_of(self.declared[key])


USD_CONVERSION = Conversion(CURRENCY, USD_RATE)


class ListPrice(NamedTuple):
    """The declared price behind a charge: its currency, its amount in that
    currency, and the US dollars per unit it was converted at (1 for USD)."""

    currency: str
    amount: Decimal
    usd_per_unit: Decimal

    def as_json(self) -> Dict[str, str]:
        return {"currency": self.currency, "amount": decimal_of(self.amount),
                "usd_per_unit": decimal_of(self.usd_per_unit)}


# ---------------------------------------------------------------------------
# Reading the `declared` member of a stored table
# ---------------------------------------------------------------------------

def split_stored(table: Any) -> Tuple[Any, Optional[Conversion], Optional[Dict[str, Any]]]:
    """A stored table split into (its body, the conversion its `declared`
    member names, the declared mirror); (table, None, None) without one.
    Raise `PricingRefused` (`declared_invalid`) for a `declared` that is not
    a currency other than USD, a rate and a mirror."""
    if not isinstance(table, dict) or DECLARED not in table:
        return table, None, None
    body = {k: v for k, v in table.items() if k != DECLARED}
    block = table[DECLARED]

    def bad(why: str) -> PricingRefused:
        return refuse(DECLARED, DECLARED_INVALID, f"declared {why}")

    if not isinstance(block, dict):
        raise bad("is an object")
    code = block.get("currency")
    if not currencies.is_currency(code) or code == CURRENCY:
        raise bad("names an ISO 4217 currency other than USD")
    rate = block.get("rate")
    if not isinstance(rate, dict) or set(rate) != {"id", "usd_per_unit", "effective_at"}:
        raise bad("names its rate: id, usd_per_unit and effective_at")
    if not isinstance(rate["id"], str) or not rate["id"] or not isinstance(rate["effective_at"], str):
        raise bad("names its rate by id and effective_at (strings)")
    try:
        moment = datetime.fromisoformat(rate["effective_at"].replace("Z", "+00:00"))
    except ValueError:
        raise bad("rate.effective_at is an RFC 3339 instant") from None
    if not isinstance(rate["usd_per_unit"], str):
        raise bad("rate.usd_per_unit is a decimal string")
    try:
        usd_per_unit = parse_rate(rate["usd_per_unit"], "declared.rate.usd_per_unit")
    except PricingRefused:
        raise bad("rate.usd_per_unit is a decimal string above 0") from None
    mirror = {k: v for k, v in block.items() if k not in ("currency", "rate")}
    conv = Conversion(code, FxRate(code, usd_per_unit, rate["id"], moment), limit=STORED_LIMIT)
    return body, conv, mirror


def declared_amount(value: Any, currency: str) -> Decimal:
    """One amount of a stored mirror: a decimal string, at least 0, within the
    currency's decimals. Raise `PricingRefused` (`declared_invalid`)."""
    if not isinstance(value, str) or not value or any(c not in "0123456789." for c in value) or value.count(".") > 1:
        raise refuse(DECLARED, DECLARED_INVALID, "declared amounts are decimal strings")
    try:
        amount = Decimal(value)
    except InvalidOperation:  # pragma: no cover - the characters above always parse
        raise refuse(DECLARED, DECLARED_INVALID, "declared amounts are decimal strings") from None
    if decimals_of(amount) > currencies.max_decimals(currency):
        raise refuse(DECLARED, DECLARED_INVALID, f"declared amounts in {currency} have at most "
                                                f"{currencies.max_decimals(currency)} decimals")
    return amount


def mirror_amounts(mirror: Any, expected: Dict[str, Any], conv: Conversion, at: str = "") -> None:
    """Check a stored mirror against the shape the body's priced members
    give (`expected`: nested dicts whose leaves are the keys the amounts are
    recorded under) and record every amount on `conv`. The mirror must have
    exactly these members: no priced member without its amount, no amount
    for anything else."""
    if not isinstance(mirror, dict) or set(mirror) != set(expected):
        raise refuse(DECLARED, DECLARED_INVALID,
                     f"declared{'.' + at if at else ''} mirrors exactly the priced members of the table")
    for name, want in expected.items():
        if isinstance(want, dict):
            mirror_amounts(mirror[name], want, conv, join(at, name))
        else:
            conv.declared[want] = declared_amount(mirror[name], conv.currency)


def check_source(table: Mapping[str, Any]) -> Optional[str]:
    """Rule 10: the trimmed `source`, or None when the table has none."""
    if "source" not in table:
        return None
    source = table["source"]
    if not isinstance(source, str):
        raise refuse("source", SOURCE_INVALID, "source is a string")
    trimmed = source.strip()
    if not 1 <= len(trimmed) <= MAX_SOURCE_LENGTH:
        raise refuse(
            "source", SOURCE_INVALID,
            f"source is 1 to {MAX_SOURCE_LENGTH} characters, not counting the spaces around it",
        )
    return trimmed


def name_problem(name: str) -> bool:
    """Whether `name` breaks rule 8 (length, control characters)."""
    if not 1 <= len(name) <= MAX_NAME_LENGTH:
        return True
    return any(unicodedata.category(ch) == "Cc" for ch in name)


def charge_on(entry: Mapping[str, Any], path: str, price_member: str) -> Optional[str]:
    """Rule 9a: an entry's `charge_on`, beside its price only; None for the
    default (charged at dispatch), which is not stored."""
    if CHARGE_ON not in entry:
        return None
    value = entry[CHARGE_ON]
    where = join(path, CHARGE_ON)
    if not isinstance(value, str) or value not in CHARGE_ON_VALUES:
        raise refuse(
            where, CHARGE_ON_INVALID,
            f'{where} is "{CHARGE_ON_DISPATCH}" (charged when dispatched, the default) '
            f'or "{CHARGE_ON_SUCCESS}" (charged only on an answer without an error)',
        )
    if price_member not in entry:
        raise refuse(
            where, CHARGE_ON_WITHOUT_PRICE,
            f"{where} says when a price is charged, and the entry has no {price_member}",
        )
    return None if value == CHARGE_ON_DISPATCH else value


class Price(NamedTuple):
    """A resolved price: micro-USD, when it is charged, and the list price
    behind it (the declared currency, amount and rate)."""

    micros: int
    charge_on: str
    list: Optional[ListPrice] = None

    @classmethod
    def of(cls, entry: "Entry", conv: Optional[Conversion] = None, key: Optional[str] = None) -> Optional["Price"]:
        price, when = entry
        if price is None:
            return None
        return cls(price, when or CHARGE_ON_DISPATCH, (conv or USD_CONVERSION).listing(key or "", price))

    @classmethod
    def default(cls, micros: Optional[int], conv: Optional[Conversion] = None,
                key: Optional[str] = None) -> Optional["Price"]:
        """A default price: always charged at dispatch."""
        if micros is None:
            return None
        return cls(micros, CHARGE_ON_DISPATCH, (conv or USD_CONVERSION).listing(key or "", micros))


#: A map entry as the normalisers hold it: (price in micros or None, charge_on or None).
Entry = Tuple[Optional[int], Optional[str]]


def map_entries(
    value: Any,
    path: str,
    *,
    price_member: str,
    not_an_object: str,
    too_many: str,
    name_invalid: str,
    entry_invalid: str,
    what: str,
    conv: Optional[Conversion] = None,
) -> Dict[str, Entry]:
    """Rules 7 to 9 over one map of named entries (`tools`, `prompts.names`,
    a card's `skills`): an object of at most 500 members, names by rule 8,
    each entry an object with at most its price member and `charge_on`."""
    entries = check_object(value, path, not_an_object, path)
    if len(entries) > MAX_ENTRIES:
        raise refuse(path, too_many, f"{path} has more than {MAX_ENTRIES} {what}")
    out: Dict[str, Entry] = {}
    for name, entry in entries.items():
        where = join(path, name)
        if name_problem(name):
            raise refuse(
                where, name_invalid,
                f"a name in {path} is 1 to {MAX_NAME_LENGTH} characters with no control character",
            )
        if not isinstance(entry, dict):
            raise refuse(where, entry_invalid, f"{where} is an object: {{\"{price_member}\": <price>}}")
        check_members(entry, (price_member, CHARGE_ON), where, entry_invalid, where)
        price = micros(entry[price_member], join(where, price_member), conv) if price_member in entry else None
        out[name] = (price, charge_on(entry, where, price_member))
    return out


def entry_json(price_member: str, entry: Entry) -> Dict[str, Any]:
    """A map entry in its stored form."""
    price, when = entry
    out: Dict[str, Any] = {}
    if price is not None:
        out[price_member] = json_number(price)
        if when is not None:
            out[CHARGE_ON] = when
    return out


def kept_entries(entries: Dict[str, Entry], has_default: bool) -> Dict[str, Entry]:
    """The entries a part stores, sorted by name: an entry without a price
    (an explicit "unpriced" against the part's default) only while the part
    has a default."""
    return {
        name: entries[name]
        for name in sorted(entries)
        if entries[name][0] is not None or has_default
    }


def reported(names: List[str]) -> List[str]:
    """A list of names reported back: sorted, at most 50."""
    return sorted(set(names))[:MAX_REPORTED_UNKNOWN]
