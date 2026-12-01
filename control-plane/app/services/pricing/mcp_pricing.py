# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's price table (`mcp_servers.tool_pricing`): what a tool call,
a resource read and a prompt get on the server cost, declared in any ISO
4217 currency (here US dollars; `"currency": "EUR"` and the tenant's EUR
rate convert every price to US dollars at save, `_numbers`).

    {
      "currency": "USD",
      "default_per_call": 0.0,
      "tools": {"screen_entity": {"per_call": 0.4}, "health_probe": {}},
      "resources": {
        "default_per_read": 0.0,
        "uris": [{"pattern": "bureau://reports/{report_id}", "per_read": 0.05}]
      },
      "prompts": {"default_per_get": 0.0, "names": {"adverse_media_summary": {"per_get": 0.02}}},
      "source": "Vendor order form FC-2026-114, list price"
    }

Each part (tools, resources, prompts) is optional and priced on its own. An
entry without its price (`"health_probe": {}`) marks that item **unpriced**
against the part's default; a price of 0 is a **declared free** item.

`normalise` validates a table as the gateway reads it and answers its one
stored form: members in a fixed order, maps sorted by name, patterns sorted,
each number the shortest decimal of its micro-USD value, `source` trimmed,
and for a table declared in another currency the `declared` member last; a
part that prices nothing is dropped and a table that prices nothing is NULL.
`declared_view` answers a stored table as it was declared (the form an
operator edits and sends back).
The `resolve_*` functions are the gateway's resolution rules, so the console
can say what a call will be charged before it is made.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from app.constants.pricing import PRICE_KIND_PROMPT, PRICE_KIND_RESOURCE, PRICE_KIND_TOOL
from app.services.pricing import _numbers as n
from app.services.pricing._uri_patterns import (
    CompiledPattern,
    PatternInvalid,
    compile_pattern,
    normalise_uri,
    winner,
)

#: The `code` of the 422 that refuses a table.
REFUSAL_CODE = "tool_pricing_invalid"

MEMBERS = ("currency", "default_per_call", "tools", "resources", "prompts", "source")
RESOURCE_MEMBERS = ("default_per_read", "uris")
URI_ENTRY_MEMBERS = ("pattern", "per_read", n.CHARGE_ON)
PROMPT_MEMBERS = ("default_per_get", "names")

TOOLS_NOT_AN_OBJECT = "tools_not_an_object"
TOO_MANY_TOOLS = "too_many_tools"
TOOL_NAME_INVALID = "tool_name_invalid"
TOOL_ENTRY_INVALID = "tool_entry_invalid"
RESOURCES_INVALID = "resources_invalid"
TOO_MANY_PATTERNS = "too_many_patterns"
PATTERN_INVALID = "pattern_invalid"
PATTERN_DUPLICATE = "pattern_duplicate"
PROMPTS_INVALID = "prompts_invalid"
TOO_MANY_PROMPTS = "too_many_prompts"


@dataclass
class UriEntry:
    pattern: CompiledPattern
    price: Optional[int]
    charge_on: Optional[str]


@dataclass
class McpPricing:
    """A valid table, read: every price in micro-USD (None = unpriced)."""

    default_per_call: Optional[int] = None
    tools: Dict[str, n.Entry] = field(default_factory=dict)
    has_resources: bool = False
    default_per_read: Optional[int] = None
    uris: List[UriEntry] = field(default_factory=list)
    has_prompts: bool = False
    default_per_get: Optional[int] = None
    prompts: Dict[str, n.Entry] = field(default_factory=dict)
    source: Optional[str] = None
    conv: n.Conversion = field(default_factory=lambda: n.Conversion(n.CURRENCY, n.USD_RATE))

    # -- the stored form --------------------------------------------------

    def stored(self, *, as_declared: bool = False) -> Optional[Dict[str, Any]]:
        """The stored form (US dollars, with `declared` for another
        currency); `as_declared`: the table as declared, in its currency."""
        number = self._number(as_declared)
        out: Dict[str, Any] = {"currency": self.conv.currency if as_declared else n.CURRENCY}
        if self.default_per_call is not None:
            out["default_per_call"] = number(KEY_DEFAULT_PER_CALL, self.default_per_call)
        tools = n.kept_entries(self.tools, self.default_per_call is not None)
        if tools:
            out["tools"] = {
                name: _entry("per_call", entry, number, tool_key(name)) for name, entry in tools.items()
            }
        resources = self._stored_resources(number)
        if resources is not None:
            out["resources"] = resources
        prompts = self._stored_prompts(number)
        if prompts is not None:
            out["prompts"] = prompts
        if len(out) == 1:
            return None
        if self.source is not None:
            out["source"] = self.source
        if not as_declared:
            block = self.conv.declared_block(self.mirror(self.conv.amount))
            if block is not None:
                out[n.DECLARED] = block
        return out

    def _number(self, as_declared: bool):
        if as_declared and not self.conv.is_usd:
            return lambda key, micros: _declared_number(self.conv.declared[key])
        return lambda key, micros: n.json_number(micros)

    def _stored_resources(self, number) -> Optional[Dict[str, Any]]:
        has_default = self.default_per_read is not None
        uris = [
            entry for entry in sorted(self.uris, key=lambda e: e.pattern.text)
            if entry.price is not None or has_default
        ]
        if not has_default and not uris:
            return None
        out: Dict[str, Any] = {}
        if has_default:
            out["default_per_read"] = number(KEY_DEFAULT_PER_READ, self.default_per_read)
        if uris:
            out["uris"] = [
                {"pattern": entry.pattern.text,
                 **_entry("per_read", (entry.price, entry.charge_on), number, uri_key(entry.pattern.text))}
                for entry in uris
            ]
        return out

    def _stored_prompts(self, number) -> Optional[Dict[str, Any]]:
        has_default = self.default_per_get is not None
        names = n.kept_entries(self.prompts, has_default)
        if not has_default and not names:
            return None
        out: Dict[str, Any] = {}
        if has_default:
            out["default_per_get"] = number(KEY_DEFAULT_PER_GET, self.default_per_get)
        if names:
            out["names"] = {
                name: _entry("per_get", entry, number, prompt_key(name)) for name, entry in names.items()
            }
        return out

    def mirror(self, leaf) -> Dict[str, Any]:
        """The places of the priced members, as the `declared` member
        mirrors them: `leaf(key)` at each (the declared amount, or the key)."""
        out: Dict[str, Any] = {}
        if self.default_per_call is not None:
            out["default_per_call"] = leaf(KEY_DEFAULT_PER_CALL)
        tools = {name: leaf(tool_key(name)) for name in sorted(self.tools) if self.tools[name][0] is not None}
        if tools:
            out["tools"] = tools
        resources: Dict[str, Any] = {}
        if self.default_per_read is not None:
            resources["default_per_read"] = leaf(KEY_DEFAULT_PER_READ)
        uris = {e.pattern.text: leaf(uri_key(e.pattern.text))
                for e in sorted(self.uris, key=lambda e: e.pattern.text) if e.price is not None}
        if uris:
            resources["uris"] = uris
        if resources:
            out["resources"] = resources
        prompts: Dict[str, Any] = {}
        if self.default_per_get is not None:
            prompts["default_per_get"] = leaf(KEY_DEFAULT_PER_GET)
        names = {name: leaf(prompt_key(name)) for name in sorted(self.prompts) if self.prompts[name][0] is not None}
        if names:
            prompts["names"] = names
        if prompts:
            out["prompts"] = prompts
        return out

    # -- resolution (the gateway's rules) ---------------------------------

    def tool(self, name: str) -> Optional[n.Price]:
        if name in self.tools:
            return n.Price.of(self.tools[name], self.conv, tool_key(name))
        return n.Price.default(self.default_per_call, self.conv, KEY_DEFAULT_PER_CALL)

    def prompt(self, name: str) -> Optional[n.Price]:
        if not self.has_prompts:
            return None
        if name in self.prompts:
            return n.Price.of(self.prompts[name], self.conv, prompt_key(name))
        return n.Price.default(self.default_per_get, self.conv, KEY_DEFAULT_PER_GET)

    def resource(self, uri: str) -> Tuple[Optional[n.Price], Optional[str]]:
        """(price, the pattern that priced it); the pattern is None when the
        read default priced it or nothing did."""
        if not self.has_resources:
            return None, None
        compiled = [entry.pattern for entry in self.uris]
        best = winner(compiled, uri)
        if best is not None:
            entry = next(e for e in self.uris if e.pattern is best)
            return (n.Price.of((entry.price, entry.charge_on), self.conv, uri_key(entry.pattern.text)),
                    entry.pattern.text)
        target = normalise_uri(uri)
        if any(p.is_template and p.matches(target) for p in compiled):
            # Templates matched and the rules could not choose: never a guess.
            return None, None
        return n.Price.default(self.default_per_read, self.conv, KEY_DEFAULT_PER_READ), None


# The keys a declared amount is recorded under (one per priced member).
KEY_DEFAULT_PER_CALL = "default_per_call"
KEY_DEFAULT_PER_READ = "resources.default_per_read"
KEY_DEFAULT_PER_GET = "prompts.default_per_get"


def tool_key(name: str) -> str:
    return n.join(n.join("tools", name), "per_call")


def prompt_key(name: str) -> str:
    return n.join(n.join("prompts.names", name), "per_get")


def uri_key(pattern: str) -> str:
    return f"resources.uris<{pattern}>"


def _declared_number(amount) -> Any:
    """A declared amount as the JSON number a request writes it."""
    text_ = n.decimal_of(amount)
    return int(text_) if "." not in text_ else float(text_)


def _entry(price_member: str, entry: n.Entry, number, key: str) -> Dict[str, Any]:
    price, when = entry
    out: Dict[str, Any] = {}
    if price is not None:
        out[price_member] = number(key, price)
        if when is not None:
            out[n.CHARGE_ON] = when
    return out


# ---------------------------------------------------------------------------
# reading a table
# ---------------------------------------------------------------------------

def read(table: Any, rates: Optional[n.RateBook] = None) -> Optional[McpPricing]:
    """Validate `table` (rules 1 to 14), as declared, and read it with every
    price converted to US dollars at `rates`; raise `PricingRefused`."""
    if table is None:
        return None
    table = n.check_object(table, "", n.NOT_AN_OBJECT, "tool_pricing")
    n.check_members(table, MEMBERS, "", n.UNKNOWN_MEMBER, "tool_pricing")
    conv = n.check_currency(table, rates)
    out = McpPricing(conv=conv)
    if "default_per_call" in table:
        out.default_per_call = n.micros(table["default_per_call"], "default_per_call", conv)
    if "tools" in table:
        out.tools = n.map_entries(
            table["tools"], "tools", price_member="per_call",
            not_an_object=TOOLS_NOT_AN_OBJECT, too_many=TOO_MANY_TOOLS,
            name_invalid=TOOL_NAME_INVALID, entry_invalid=TOOL_ENTRY_INVALID, what="tools", conv=conv,
        )
    if "resources" in table:
        _read_resources(table["resources"], out)
    if "prompts" in table:
        _read_prompts(table["prompts"], out)
    out.source = n.check_source(table)
    return out


def _read_resources(value: Any, out: McpPricing) -> None:
    part = n.check_object(value, "resources", RESOURCES_INVALID, "resources")
    n.check_members(part, RESOURCE_MEMBERS, "resources", RESOURCES_INVALID, "resources")
    out.has_resources = True
    if "default_per_read" in part:
        out.default_per_read = n.micros(part["default_per_read"], "resources.default_per_read", out.conv)
    if "uris" not in part:
        return
    uris = part["uris"]
    if not isinstance(uris, list):
        raise n.refuse("resources.uris", RESOURCES_INVALID, "resources.uris is an array of {pattern, per_read}")
    if len(uris) > n.MAX_ENTRIES:
        raise n.refuse(
            "resources.uris", TOO_MANY_PATTERNS,
            f"resources.uris has more than {n.MAX_ENTRIES} patterns",
        )
    shapes: Dict[str, int] = {}
    for index, entry in enumerate(uris):
        where = n.at("resources.uris", index)
        if not isinstance(entry, dict) or "pattern" not in entry:
            raise n.refuse(where, RESOURCES_INVALID, f"{where} is an object {{pattern, per_read}}")
        n.check_members(entry, URI_ENTRY_MEMBERS, where, RESOURCES_INVALID, where)
        try:
            pattern = compile_pattern(entry["pattern"])
        except PatternInvalid as invalid:
            raise n.refuse(
                n.join(where, "pattern"), PATTERN_INVALID,
                f"{where}.pattern is an absolute URI or a URI template with {{name}} or "
                f"{{+name}} expressions, 1 to 1024 characters: {invalid}",
            ) from None
        if pattern.shape in shapes:
            raise n.refuse(
                n.join(where, "pattern"), PATTERN_DUPLICATE,
                f"{where}.pattern matches the same URIs as resources.uris[{shapes[pattern.shape]}].pattern",
            )
        shapes[pattern.shape] = index
        price = (
            n.micros(entry["per_read"], n.join(where, "per_read"), out.conv, key=uri_key(pattern.text))
            if "per_read" in entry else None
        )
        out.uris.append(UriEntry(pattern, price, n.charge_on(entry, where, "per_read")))


def _read_prompts(value: Any, out: McpPricing) -> None:
    part = n.check_object(value, "prompts", PROMPTS_INVALID, "prompts")
    n.check_members(part, PROMPT_MEMBERS, "prompts", PROMPTS_INVALID, "prompts")
    out.has_prompts = True
    if "default_per_get" in part:
        out.default_per_get = n.micros(part["default_per_get"], "prompts.default_per_get", out.conv)
    if "names" in part:
        out.prompts = n.map_entries(
            part["names"], "prompts.names", price_member="per_get",
            not_an_object=PROMPTS_INVALID, too_many=TOO_MANY_PROMPTS,
            name_invalid=TOOL_NAME_INVALID, entry_invalid=PROMPTS_INVALID, what="prompts", conv=out.conv,
        )


# ---------------------------------------------------------------------------
# normalising for storage
# ---------------------------------------------------------------------------

@dataclass
class Discovered:
    """What capability discovery found on the server."""

    tools: List[str] = field(default_factory=list)
    prompts: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    resource_templates: List[str] = field(default_factory=list)

    @classmethod
    def of(cls, capabilities: Optional[Mapping[str, Any]]) -> "Discovered":
        caps = capabilities or {}

        def names(key: str, member: str) -> List[str]:
            items = caps.get(key) or []
            return [
                item[member] for item in items
                if isinstance(item, Mapping) and isinstance(item.get(member), str)
            ]

        return cls(
            tools=names("tools", "name"),
            prompts=names("prompts", "name"),
            resources=names("resources", "uri"),
            resource_templates=names("resource_templates", "uriTemplate"),
        )


@dataclass
class Unknown:
    """Names a stored table prices that discovery has not found (sorted, at most 50 each)."""

    tools: List[str] = field(default_factory=list)
    prompts: List[str] = field(default_factory=list)
    patterns: List[str] = field(default_factory=list)

    def as_response(self) -> Dict[str, List[str]]:
        return {
            "tool_pricing_unknown_tools": self.tools,
            "tool_pricing_unknown_prompts": self.prompts,
            "tool_pricing_unmatched_patterns": self.patterns,
        }


def normalise(table: Any, rates: Optional[n.RateBook] = None) -> Optional[Dict[str, Any]]:
    """The stored form of `table`, declared in its currency and converted at
    `rates` (None prices nothing); raise `PricingRefused`."""
    pricing = read(table, rates)
    return pricing.stored() if pricing is not None else None


def declared_view(stored: Optional[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    """A stored table as it was declared: its currency and declared amounts,
    no `declared` member; the form an operator edits and sends back."""
    pricing = read_stored(stored)
    return pricing.stored(as_declared=True) if pricing is not None else None


def unknown(stored: Optional[Mapping[str, Any]], discovered: Discovered) -> Unknown:
    """What a stored table names that `discovered` does not have."""
    pricing = read_stored(stored)
    if pricing is None:
        return Unknown()
    tools = set(discovered.tools)
    prompts = set(discovered.prompts)
    uris = [normalise_uri(u) for u in discovered.resources]
    template_shapes = set()
    for template in discovered.resource_templates:
        try:
            template_shapes.add(compile_pattern(template).shape)
        except PatternInvalid:
            continue
    unmatched = [
        entry.pattern.text for entry in pricing.uris
        if entry.pattern.shape not in template_shapes
        and not any(entry.pattern.matches(uri) for uri in uris)
    ]
    return Unknown(
        tools=n.reported([name for name in pricing.tools if name not in tools]),
        prompts=n.reported([name for name in pricing.prompts if name not in prompts]),
        patterns=n.reported(unmatched),
    )


def read_stored(stored: Optional[Mapping[str, Any]]) -> Optional[McpPricing]:
    """A stored table, read as the gateway reads it: a table the rules
    refuse (written around this module) prices nothing, never 0."""
    try:
        return read_stored_strict(stored)
    except n.PricingRefused:
        return None


def read_stored_strict(stored: Any) -> Optional[McpPricing]:
    """A stored table: a body in US dollars and, when declared in another
    currency, a `declared` member that mirrors exactly its priced members.
    Raise `PricingRefused`."""
    body, conv, mirror = n.split_stored(stored)
    pricing = read(body, n.STORED)
    if pricing is None or conv is None:
        return pricing
    n.mirror_amounts(mirror, pricing.mirror(lambda key: key), conv)
    pricing.conv = conv
    return pricing


# ---------------------------------------------------------------------------
# resolution
# ---------------------------------------------------------------------------

def resolve_tool(table: Any, name: str) -> Optional[n.Price]:
    """The price of `tools/call` of `name`; None = unpriced."""
    pricing = read_stored(table)
    return pricing.tool(name) if pricing is not None else None


def resolve_prompt(table: Any, name: str) -> Optional[n.Price]:
    """The price of `prompts/get` of `name`; None = unpriced."""
    pricing = read_stored(table)
    return pricing.prompt(name) if pricing is not None else None


def resolve_resource(table: Any, uri: str) -> Tuple[Optional[n.Price], Optional[str]]:
    """(price of `resources/read` of `uri`, the pattern that priced it)."""
    pricing = read_stored(table)
    return pricing.resource(uri) if pricing is not None else (None, None)


def resolve(table: Any, kind: str, item: str) -> Tuple[Optional[n.Price], Optional[str]]:
    """One item of one kind (`tool`, `resource` or `prompt`): (price, pattern)."""
    if kind == PRICE_KIND_RESOURCE:
        return resolve_resource(table, item)
    if kind == PRICE_KIND_TOOL:
        return resolve_tool(table, item), None
    if kind == PRICE_KIND_PROMPT:
        return resolve_prompt(table, item), None
    raise ValueError(f"an MCP server prices tool, resource and prompt, not {kind!r}")


# ---------------------------------------------------------------------------
# the closure's form: integers of micro-USD
# ---------------------------------------------------------------------------

def closure_form(
    stored: Optional[Mapping[str, Any]],
    only_tools: Optional[Iterable[str]] = None,
    *,
    only_prompts: Optional[Iterable[str]] = None,
    with_resources: bool = False,
) -> Optional[Dict[str, Any]]:
    """The table as an AI System's contract carries it: every price an
    integer of micro-USD (None = an explicit unpriced entry), maps sorted.
    None for no table.

    `only_tools` (with `only_prompts` and `with_resources`) is the form a
    virtual server's binding carries for one backing server: only what the
    virtual server maps, each item resolved (an unlisted one by the
    default), so no default bucket is left; the resources part whole when it
    maps any resource (a read is priced by the URI it names)."""
    pricing = read_stored(stored)
    if pricing is None:
        return None
    if only_tools is not None or only_prompts is not None or with_resources:
        tools = {name: pricing.tool(name) for name in sorted(set(only_tools or ()))}
        prompts = {name: pricing.prompt(name) for name in sorted(set(only_prompts or ()))}
        whole = closure_form(stored)
        out: Dict[str, Any] = {
            "default_per_call_micros": None,
            "tools": {name: _micros(price) for name, price in tools.items()},
            "resources": whole["resources"] if with_resources else None,
            "prompts": (
                {"default_per_get_micros": None,
                 "names": {name: _micros(price) for name, price in prompts.items()}}
                if prompts else None
            ),
            "source": pricing.source,
        }
        marks: Dict[str, List[str]] = {}
        success_tools = [name for name, price in tools.items() if price and price.charge_on != n.CHARGE_ON_DISPATCH]
        success_prompts = [name for name, price in prompts.items() if price and price.charge_on != n.CHARGE_ON_DISPATCH]
        success_uris = (whole.get("charge_on_success") or {}).get("resources") if with_resources else None
        if success_tools:
            marks["tools"] = success_tools
        if success_uris:
            marks["resources"] = success_uris
        if success_prompts:
            marks["prompts"] = success_prompts
        if marks:
            out["charge_on_success"] = marks
        out.update(_declared_closure(pricing, whole=False))
        return out
    return {
        "default_per_call_micros": pricing.default_per_call,
        "tools": {name: pricing.tools[name][0] for name in sorted(pricing.tools)},
        "resources": (
            {
                "default_per_read_micros": pricing.default_per_read,
                "uris": sorted([e.pattern.text, e.price] for e in pricing.uris),
            }
            if pricing.has_resources else None
        ),
        "prompts": (
            {
                "default_per_get_micros": pricing.default_per_get,
                "names": {name: pricing.prompts[name][0] for name in sorted(pricing.prompts)},
            }
            if pricing.has_prompts else None
        ),
        "source": pricing.source,
        **_charge_on_closure(pricing),
        **_declared_closure(pricing, whole=True),
    }


def _micros(price: Optional[n.Price]) -> Optional[int]:
    return None if price is None else price.micros


def _charge_on_closure(pricing: McpPricing) -> Dict[str, Any]:
    """Entries charged only on success, when any: when a price is charged is
    part of what the price means, so it moves the contract too. Absent when
    every entry charges at dispatch, so such a table's form is unchanged."""
    marks: Dict[str, List[str]] = {}
    tools = sorted(name for name, (_, when) in pricing.tools.items() if when)
    uris = sorted(e.pattern.text for e in pricing.uris if e.charge_on)
    prompts = sorted(name for name, (_, when) in pricing.prompts.items() if when)
    if tools:
        marks["tools"] = tools
    if uris:
        marks["resources"] = uris
    if prompts:
        marks["prompts"] = prompts
    return {"charge_on_success": marks} if marks else {}


def _declared_closure(pricing: McpPricing, *, whole: bool) -> Dict[str, Any]:
    """A table declared in another currency: the currency and the rate it
    was converted at (and, for the whole table, every declared amount), so a
    rate change moves the contract even where the US-dollar prices round to
    the same micros. Absent for US dollars, so such a table's form is
    unchanged."""
    return declared_closure(pricing.conv, pricing.mirror(pricing.conv.amount) if whole else None)


def declared_closure(conv: n.Conversion, amounts: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if conv.is_usd:
        return {}
    out: Dict[str, Any] = {"currency": conv.currency, "usd_per_unit": conv.rate.usd_per_unit_text}
    if amounts is not None:
        out["amounts"] = amounts
    return {"declared": out}
