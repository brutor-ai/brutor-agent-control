# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Declared price tables: every normalising and resolving case both planes
share (`tests/tool_pricing_fixture.py`), run through this plane's
normalisers and resolvers, plus what the fixture leaves to this plane (the
stored form reads back unchanged, numbers by micro value, the 422 body).

* `normalise_cases`, `normalise_skill_cases`, `normalise_task_cases`: the
  stored form (member order, sorting, numbers) or the refusal's `field` and
  `problem`; the undiscovered names reported.
* `resolve_cases`, `resource_resolve_cases`, `prompt_resolve_cases`,
  `skill_resolve_cases`, `task_resolve_cases`: the gateway's resolution.
* `malformed_core_cases`: a table the rules refuse resolves nothing (never
  0), and this plane refuses to store it.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from app.services.pricing import _numbers as n
from app.services.pricing import mcp_pricing, skill_pricing, task_pricing
from app.services.pricing._uri_patterns import compile_pattern
from tests.tool_pricing_fixture import as_micros, case_input, case_rates, section


def _ids(name):
    return [c["name"] for c in section(name)]


def _params(name):
    return pytest.mark.parametrize("case", section(name), ids=_ids(name))


_VIEWS = {mcp_pricing.normalise: mcp_pricing.declared_view, skill_pricing.normalise: skill_pricing.declared_view,
          task_pricing.normalise: task_pricing.declared_view}


def _expect_normalise(normalise, case):
    expect = case["expect"]
    rates = case_rates(case)
    if "refused" in expect:
        with pytest.raises(n.PricingRefused) as refused:
            normalise(case_input(case), rates)
        assert (refused.value.field, refused.value.problem) == (
            expect["refused"]["field"], expect["refused"]["problem"],
        ), refused.value.message
        assert refused.value.message
        return None
    stored = normalise(case_input(case), rates)
    assert as_micros(stored) == as_micros(expect["stored"])
    assert list(stored or {}) == list(expect["stored"] or {})  # member order, `declared` last
    # The stored form reads back to the table as declared, which stores to
    # the same form at the same rate.
    assert normalise(_VIEWS[normalise](stored), rates) == stored
    return stored


@_params("normalise_cases")
def test_mcp_normalise(case):
    stored = _expect_normalise(mcp_pricing.normalise, case)
    if "discovered" in case:
        d = case["discovered"]
        found = mcp_pricing.unknown(stored, mcp_pricing.Discovered(
            tools=d["tools"], prompts=d["prompts"], resources=d["resources"],
            resource_templates=d["resource_templates"],
        ))
        expect = case["expect"]
        assert found.tools == expect["unknown_tools"]
        assert found.prompts == expect["unknown_prompts"]
        assert found.patterns == expect["unmatched_patterns"]


@_params("normalise_skill_cases")
def test_skill_normalise(case):
    _expect_normalise(skill_pricing.normalise, case)


@_params("normalise_task_cases")
def test_task_normalise(case):
    stored = _expect_normalise(task_pricing.normalise, case)
    if "discovered" in case:
        assert task_pricing.unknown_skills(stored, case["discovered"]["skills"]) == case["expect"]["unknown_skills"]


def _priced(expect):
    if expect == "unpriced":
        return None
    listed = expect["list"]
    return n.Price(expect["priced"], expect["charge_on"],
                   n.ListPrice(listed["currency"], Decimal(listed["amount"]), Decimal(listed["usd_per_unit"])))


@_params("resolve_cases")
def test_resolve_tool(case):
    assert mcp_pricing.resolve_tool(case["table"], case["tool"]) == _priced(case["expect"])


@_params("resource_resolve_cases")
def test_resolve_resource(case):
    price, pattern = mcp_pricing.resolve_resource(case["table"], case["uri"])
    if case["expect"] == "unpriced":
        assert price is None
    else:
        assert (price, pattern) == (_priced(case["expect"]), case["expect"]["pattern"])


@_params("prompt_resolve_cases")
def test_resolve_prompt(case):
    assert mcp_pricing.resolve_prompt(case["table"], case["prompt"]) == _priced(case["expect"])


@_params("skill_resolve_cases")
def test_resolve_skill(case):
    assert skill_pricing.resolve_skill(case["table"]) == _priced(case["expect"])


@_params("task_resolve_cases")
def test_resolve_task(case):
    skill_id = task_pricing.skill_id_for(case["card_skills"], case["request_skill_id"])
    assert task_pricing.resolve_task(case["table"], skill_id) == _priced(case["expect"])


@_params("malformed_core_cases")
def test_malformed_table_prices_nothing(case):
    with pytest.raises(n.PricingRefused):
        mcp_pricing.normalise(case["table"])
    with pytest.raises(n.PricingRefused):
        mcp_pricing.read_stored_strict(case["table"])
    for probe in case["probes"]:
        assert mcp_pricing.resolve(case["table"], probe["kind"], probe["item"])[0] is None, probe


_RENORMALISE = {"mcp_server": mcp_pricing, "skill": skill_pricing, "task": task_pricing}


@_params("renormalise_cases")
def test_renormalise(case):
    """What a rate change does to one stored table: the declared table it
    reads back to, converted at the new rate (`currency_rates.set_rate`)."""
    module = _RENORMALISE[case["kind"]]
    before = module.normalise(case["input"], case_rates(case, "rates_before"))
    assert as_micros(before) == as_micros(case["expect"]["before"])
    after_expect = case["expect"]["after"]
    declared = module.declared_view(before)
    assert declared == module.declared_view(module.normalise(case["input"], case_rates(case, "rates_before")))
    if "refused" in after_expect:
        with pytest.raises(n.PricingRefused) as refused:
            module.normalise(declared, case_rates(case, "rates_after"))
        assert (refused.value.field, refused.value.problem) == (
            after_expect["refused"]["field"], after_expect["refused"]["problem"])
        return
    after = module.normalise(declared, case_rates(case, "rates_after"))
    assert as_micros(after) == as_micros(after_expect)
    # The declared amounts did not move; only the dollars and the rate did.
    assert module.declared_view(after) == declared


@_params("price_limit_cases")
def test_price_limit(case):
    """One priced call against the tenant's maximum price per call and the
    installation ceiling: the lower of the two binds."""
    limit = n.PriceLimit(case["price_limit_micros"], case["ceiling_micros"])
    assert limit.admits(case["price_micros"]) is (case["expect"] == "admitted")


def test_every_section_is_present_and_counted():
    # A section this plane does not run would let the two planes drift.
    counts = {name: len(section(name)) for name in (
        "normalise_cases", "normalise_skill_cases", "normalise_task_cases", "resolve_cases",
        "resource_resolve_cases", "prompt_resolve_cases", "skill_resolve_cases",
        "task_resolve_cases", "malformed_core_cases", "claim_cases", "diff_cases", "renormalise_cases",
        "price_limit_cases",
    )}
    assert all(counts.values()), counts


# -- what the fixture leaves to this plane ---------------------------------

def test_numbers_are_stored_as_the_shortest_decimal_of_their_micros():
    stored = mcp_pricing.normalise({"currency": "USD", "default_per_call": 2.50, "tools": {"a": {"per_call": 1000.0}}})
    assert stored == {"currency": "USD", "default_per_call": 2.5, "tools": {"a": {"per_call": 1000}}}
    assert isinstance(stored["tools"]["a"]["per_call"], int)
    assert n.decimal_text(1) == "0.000001"
    assert n.decimal_text(12_340_000) == "12.34"
    assert n.decimal_text(0) == "0"


def test_a_big_integer_is_out_of_range_not_an_overflow():
    with pytest.raises(n.PricingRefused) as refused:
        mcp_pricing.normalise({"currency": "USD", "default_per_call": 10**400})
    assert refused.value.problem == n.OUT_OF_RANGE


@pytest.mark.parametrize("pattern", [
    "bureau://reports/{report_id} ",  # a space
    "bureau://reports/<id>",
    "bureau://reports/%zz",
    "bureau://reports/}",
    "bureau://reports/{report_id}}",
    "{+base}/reports",  # no scheme before the first variable
])
def test_a_pattern_is_a_uri_or_a_simple_template(pattern):
    with pytest.raises(n.PricingRefused) as refused:
        mcp_pricing.normalise({"currency": "USD", "resources": {"uris": [{"pattern": pattern, "per_read": 0.1}]}})
    assert refused.value.problem == mcp_pricing.PATTERN_INVALID


def test_matching_a_long_uri_is_linear():
    # A template of many variables against a URI that almost matches: a
    # backtracking matcher would take exponential time here.
    pattern = compile_pattern("x://h/" + "{+a}" * 1 + "".join(f"{{+v{i}}}-" for i in range(30)) + "end")
    import time

    started = time.perf_counter()
    assert not pattern.matches("x://h/" + "-" * 2000 + "nope")
    assert time.perf_counter() - started < 2.0


def test_a_tie_the_rules_cannot_break_prices_nothing():
    # Two templates of different shape, equal literal length, both simple:
    # rule 13 lets both in; a URI both match is never guessed.
    table = {"currency": "USD", "resources": {"default_per_read": 0.01, "uris": [
        {"pattern": "x://h/{a}-z", "per_read": 0.1},
        {"pattern": "x://h/z-{b}", "per_read": 0.2},
    ]}}
    assert mcp_pricing.normalise(table) is not None
    assert mcp_pricing.resolve_resource(table, "x://h/z-z") == (None, None)
    price, pattern = mcp_pricing.resolve_resource(table, "x://h/q-z")
    assert (price[:2], pattern) == ((100000, "dispatch"), "x://h/{a}-z")


def test_the_closure_form_is_integers_of_micros():
    stored = mcp_pricing.normalise({
        "currency": "USD", "default_per_call": 0.1,
        "tools": {"b": {"per_call": 0.4}, "a": {}},
        "resources": {"uris": [{"pattern": "x://r/{id}", "per_read": 0.05}]},
        "source": "Order form",
    })
    assert mcp_pricing.closure_form(stored) == {
        "default_per_call_micros": 100000,
        "tools": {"a": None, "b": 400000},
        "resources": {"default_per_read_micros": None, "uris": [["x://r/{id}", 50000]]},
        "prompts": None,
        "source": "Order form",
    }
    assert mcp_pricing.closure_form(None) is None
    assert mcp_pricing.closure_form(stored, only_tools=["b", "c"])["tools"] == {"b": 400000, "c": 100000}
    assert skill_pricing.closure_form({"currency": "USD", "per_invocation": 0.15}) == {
        "per_invocation_micros": 150000, "source": None,
    }
