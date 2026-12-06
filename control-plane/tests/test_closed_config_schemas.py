# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The closed blocks of the configuration kinds: an `AISystem`'s envelope,
outcomes and data-scope keys and rules, every binding's limits (and a
group's LLM and skill limits), and a `RunPolicy`'s rule.

Each block's schema (`GET /v1/admin/config/schema`, the schema `brutor
validate` checks offline) and the check the plan runs come from one model,
and these tests hold them to each other and to the product's own check (the
admin API's): one case per envelope term, rule kind and member, limit
section and key, outcome member and data-scope member, each valid and
misspelt, and the wrong types. The three verdicts are equal in every case:

* the published JSON Schema (jsonschema, Draft 2020-12);
* the kind's spec model (what the plan parses a document with);
* the product's check: `validate_envelope`, `validate_catalogue`,
  `check_data_scope`, `validate_rule`, the limits validators.

And the member lists of the models are the product's own lists, so a member
added to the product and not to its model (or the other way round) fails
here. A plan refuses an unknown member at every nesting level, with the
member's path.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.endpoints.admin.config import create_config_router
from app.api.v1.models.admin import limits_documents as ld
from app.api.v1.models.admin.mcp_limits_document import (
    McpDataLimitsDocument,
    McpExecutionLimitsDocument,
    McpFrequencyLimitsDocument,
    McpLimitsDocument,
)
from app.composition.config_kinds import CONFIG_KINDS
from app.core.logging_system import BrutorLogger
from app.database.models.resource_group import MCP_FREQUENCY_KEYS, MCP_LIMITS_KEYS, ResourceGroup
from app.services import ai_system_data_scope as scope
from app.services import ai_system_envelope as env
from app.services import ai_system_outcome_catalogue as catalogue
from app.services import run_policies as rp
from app.services import run_policy_schema as rs
from app.services.config_as_code.kinds import doc_case
from app.constants import outcomes as oc
from tests.admin_endpoint_harness import build_admin_harness
from tests.core_repo import core_repo_path

# ── the three verdicts ───────────────────────────────────────────────────


def _schema(kind: str) -> Dict[str, Any]:
    """The spec schema of `kind`, as the server publishes it."""
    return CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True)


_VALIDATORS: Dict[str, Draft202012Validator] = {}


def schema_ok(kind: str, spec: Dict[str, Any]) -> bool:
    if kind not in _VALIDATORS:
        _VALIDATORS[kind] = Draft202012Validator(_schema(kind))
    return _VALIDATORS[kind].is_valid(spec)


def model_problems(kind: str, spec: Dict[str, Any]) -> List[Tuple[str, str]]:
    try:
        CONFIG_KINDS.handler(kind).spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


def agree(kind: str, spec: Dict[str, Any], product_ok: Optional[bool], valid: bool) -> List[Tuple[str, str]]:
    """Assert that the schema, the spec model and the product's check (when
    given) all say `valid`; return the model's problems."""
    problems = model_problems(kind, spec)
    verdicts = {"schema": schema_ok(kind, spec), "model": not problems}
    if product_ok is not None:
        verdicts["product"] = product_ok
    assert set(verdicts.values()) == {valid}, (verdicts, problems, spec)
    return problems


def _ok(fn) -> bool:
    try:
        fn()
    except Exception:
        return False
    return True


# ── the envelope: one case per term ──────────────────────────────────────


def _term_value(term: str) -> Any:
    spec = env.ENVELOPE_TERMS[term]
    unit = spec["unit"]
    if unit == env.UNIT_FLAG:
        return True
    if unit == env.UNIT_MAP:
        return {"mcp:crm/get_order": 3} if env.MAP_KEY_KINDS[term] == "action" else {"mcp": 3}
    return {"usd": 2.5, "rate": 0.25, "count": 3, "seconds": 60}[unit]


def _declaration(term: str, value: Any) -> Dict[str, Any]:
    spec = env.ENVELOPE_TERMS[term]
    key = f"{term}:refunded" if spec.get("parameterized") else term
    out = {key: value}
    if spec.get("requires"):
        out[spec["requires"]] = _term_value(spec["requires"])
    return out


TERMS = sorted(env.ENVELOPE_TERMS)


@pytest.mark.parametrize("term", TERMS)
def test_each_envelope_term_is_valid_and_misspelt_is_refused(term):
    declared = _declaration(term, _term_value(term))
    agree("AISystem", {"envelope": declared}, _ok(lambda: env.validate_envelope(declared)), True)
    misspelt = {(k + "x" if k.startswith(term) and ":" not in k else k.replace(term, term + "x")): v
                for k, v in declared.items()}
    problems = agree("AISystem", {"envelope": misspelt}, _ok(lambda: env.validate_envelope(misspelt)), False)
    assert any(p.startswith("envelope.") and "unknown envelope term" in m for p, m in problems), problems


@pytest.mark.parametrize("term", TERMS)
def test_each_envelope_term_refuses_a_value_of_the_wrong_type(term):
    unit = env.ENVELOPE_TERMS[term]["unit"]
    wrong = {env.UNIT_FLAG: False, env.UNIT_MAP: [1]}.get(unit, "2")
    declared = _declaration(term, wrong)
    agree("AISystem", {"envelope": declared}, _ok(lambda: env.validate_envelope(declared)), False)


@pytest.mark.parametrize("envelope, valid", [
    ({"max_outcome_share:refunded.partial": 0.2}, True),
    ({"max_outcome_share": 0.2}, False),
    ({"max_outcome_share:Not An Id": 0.2}, False),
    ({"max_cost_per_run_usd:refunded": 1.0}, False),
    ({"new_runs_window_seconds": 60}, False),
    ({"max_new_runs_per_window": 10, "new_runs_window_seconds": 60}, True),
    ({"max_calls_per_action_per_run": {"mcp:crm/*": 3}}, False),
    ({"max_calls_per_action_per_run": {"llm:gpt": 3}}, False),
    ({"max_calls_per_surface_per_run": {"web": 3}}, False),
    ({"max_calls_per_surface_per_run": {"mcp": 0}}, False),
    ({"min_completion_rate": 1.5}, False),
    ({"max_cost_per_run_usd": 0}, False),
    ({"max_cost_per_run_usd": None}, False),
])
def test_the_envelope_schema_and_its_check_agree(envelope, valid):
    agree("AISystem", {"envelope": envelope}, _ok(lambda: env.validate_envelope(envelope)), valid)


def test_the_envelope_schema_is_the_contracts_with_what_a_declaration_must_also_be():
    published = _schema("AISystem")["properties"]["envelope"]["anyOf"][0]
    contract = env.contract_envelope_schema()
    assert published["properties"].keys() == contract["properties"].keys()
    assert published["patternProperties"] == contract["patternProperties"]
    assert published["additionalProperties"] is False
    assert published["dependentRequired"] == {"new_runs_window_seconds": ["max_new_runs_per_window"]}


# ── outcomes ─────────────────────────────────────────────────────────────

OUTCOME = {"id": "refunded", "label": "Refunded", "countsTowardBaseline": True}
#: A valid value of each member of each part, in file form.
OUTCOME_MEMBERS = {
    "description": "Money back",
    "expect": {"maxActions": 4},
    "variants": [{"id": "partial", "label": "Partial"}],
    "basis": {"require": ["record"], "maxValiditySeconds": 600},
}
EXPECT_MEMBERS = {"maxActions": 4, "maxModelCalls": 2, "maxCostUsd": 0.5,
                  "requiresCapabilities": ["mcp:crm/get_order"], "forbidsCapabilities": ["mcp:crm/delete"]}
BASIS_MEMBERS = {"require": ["record", "as_of"], "maxValiditySeconds": 600, "requireSignature": True}
VARIANT_MEMBERS = {"description": "Some of it", "expect": {"maxCostUsd": 1}}


def _catalogue_ok(outcomes: Any) -> bool:
    return _ok(lambda: catalogue.validate_catalogue(doc_case.to_product(outcomes)))


def _outcome_cases() -> List[Tuple[str, Dict[str, Any]]]:
    cases = [(f"outcome.{m}", {**OUTCOME, m: v}) for m, v in OUTCOME_MEMBERS.items()]
    cases += [(f"expect.{m}", {**OUTCOME, "expect": {m: v}}) for m, v in EXPECT_MEMBERS.items()]
    cases += [(f"basis.{m}", {**OUTCOME, "basis": {**BASIS_MEMBERS, m: v}}) for m, v in BASIS_MEMBERS.items()]
    cases += [(f"variant.{m}", {**OUTCOME, "variants": [{"id": "partial", "label": "Partial", m: v}]})
              for m, v in VARIANT_MEMBERS.items()]
    return cases


def _misspell(doc: Dict[str, Any], path: str) -> Dict[str, Any]:
    """`doc` with the member `path` names (its last part) misspelt."""
    part, member = path.split(".")
    out = copy.deepcopy(doc)
    target = {"outcome": out, "expect": out.get("expect"), "basis": out.get("basis"),
              "variant": (out.get("variants") or [None])[0]}[part]
    target[member + "x"] = target.pop(member)
    return out


@pytest.mark.parametrize("path, outcome", _outcome_cases(), ids=[c[0] for c in _outcome_cases()])
def test_each_outcome_member_is_valid_and_misspelt_is_refused(path, outcome):
    agree("AISystem", {"outcomes": [outcome]}, _catalogue_ok([outcome]), True)
    bad = _misspell(outcome, path)
    problems = agree("AISystem", {"outcomes": [bad]}, _catalogue_ok([bad]), False)
    assert any(p.endswith(path.split(".")[1] + "x") for p, _ in problems), problems


@pytest.mark.parametrize("outcome", [
    {**OUTCOME, "countsTowardBaseline": "yes"},
    {**OUTCOME, "id": "Not An Id"},
    {**OUTCOME, "label": ""},
    {"id": "refunded", "label": "Refunded"},
    {**OUTCOME, "expect": {"maxActions": -1}},
    {**OUTCOME, "expect": {"maxActions": True}},
    {**OUTCOME, "basis": {"require": ["recordz"], "maxValiditySeconds": 600}},
    {**OUTCOME, "basis": {"require": ["record", "record"], "maxValiditySeconds": 600}},
    {**OUTCOME, "basis": {"require": ["record"], "maxValiditySeconds": 0}},
    {**OUTCOME, "variants": [{"id": "partial", "label": "Partial", "basis": {}}]},
])
def test_an_outcome_of_the_wrong_type_is_refused_everywhere(outcome):
    agree("AISystem", {"outcomes": [outcome]}, _catalogue_ok([outcome]), False)


def test_a_snake_case_member_is_refused_with_the_form_files_write():
    problems = agree("AISystem", {"outcomes": [{"id": "a", "label": "A", "counts_toward_baseline": True}]}, None,
                     False)
    assert ("outcomes.0.counts_toward_baseline",
            "write it as 'countsTowardBaseline' (files name members in camelCase)") in problems


def test_the_outcome_models_have_the_catalogues_members():
    assert set(catalogue.Outcome.model_fields) == set(catalogue._OUTCOME_KEYS)
    assert set(catalogue.OutcomeVariant.model_fields) == set(catalogue._VARIANT_KEYS)
    assert set(catalogue.OutcomeExpect.model_fields) == set(oc.EXPECT_KEYS)
    assert set(catalogue.OutcomeBasis.model_fields) == set(oc.BASIS_SPEC_KEYS)


# ── the data scope ───────────────────────────────────────────────────────

SCOPE = {"mode": "audit", "keys": [{"key": "customer", "source": "declared"}],
         "rules": [{"tool": "crm/crm_get", "argument": "customer_id", "key": "customer"}],
         "unscopedTools": ["skill:search"]}


def _scope_ok(spec: Dict[str, Any]) -> bool:
    return _ok(lambda: scope.check_data_scope(doc_case.to_product(spec)))


@pytest.mark.parametrize("part, member", [("keys", "key"), ("keys", "source"), ("rules", "tool"),
                                          ("rules", "argument"), ("rules", "key")])
def test_each_data_scope_member_is_valid_and_misspelt_is_refused(part, member):
    agree("AISystem", {"dataScope": SCOPE}, _scope_ok(SCOPE), True)
    bad = copy.deepcopy(SCOPE)
    bad[part][0][member + "x"] = bad[part][0].pop(member)
    problems = agree("AISystem", {"dataScope": bad}, _scope_ok(bad), False)
    assert any(p == f"dataScope.{part}.0.{member}x" for p, _ in problems), problems


@pytest.mark.parametrize("change", [
    {"keys": [{"key": "Customer"}]},
    {"keys": [{"key": "customer", "source": "guessed"}]},
    {"rules": [{"tool": "skills:report", "argument": "customer_id", "key": "customer"}]},
    {"rules": [{"tool": "crm/crm_get", "argument": "customer id", "key": "customer"}]},
    # An MCP tool is named as <server id>/<tool> (the release's rule): a bare name is refused.
    {"rules": [{"tool": "crm_get", "argument": "customer_id", "key": "customer"}]},
    {"rules": [{"tool": "", "argument": "customer_id", "key": "customer"}]},
    {"unscopedTools": [""]},
    {"mode": "strict"},
])
def test_a_data_scope_of_the_wrong_type_is_refused_everywhere(change):
    bad = {**SCOPE, **change}
    agree("AISystem", {"dataScope": bad}, _scope_ok(bad), False)


def test_the_admin_apis_data_scope_is_closed_too():
    with pytest.raises(Exception):
        scope.check_data_scope({"keys": [{"key": "customer", "colour": "red"}]})


# ── run policies: every kind, every member ───────────────────────────────

EVENT = {"action": "mcp:crm/get_order", "phase": "response"}
APPLIES = {"action": "mcp:pay/refund"}
CTX = rp.ValidationContext(
    extractors=[{"action": "mcp:crm/get_order", "phase": "response", "facts": [
        {"name": "verified", "type": "boolean"}, {"name": "checked_at", "type": "timestamp"},
        {"name": "customer_id", "type": "string"}]}],
    dependencies=[{"id": "kyc", "type": "shared_service", "card": "kyc-service", "expected_outcomes": ["approved"]}],
    catalogues={"kyc-service": [{"id": "approved", "basis": {"require": ["record", "as_of", "ruleset"]}}]},
    schemas={"mcp:pay/refund": {"loan_id": {}, "version": {}}},
)

BASE_RULES: Dict[str, Dict[str, Any]] = {
    "requires": {"kind": "requires", "effect": "deny", "applies_to": APPLIES, "event": EVENT},
    "forbids_after": {"kind": "forbids_after", "effect": "deny", "applies_to": APPLIES, "event": EVENT},
    "at_most": {"kind": "at_most", "effect": "deny", "applies_to": APPLIES, "event": EVENT, "n": 3},
    "sum_at_most": {"kind": "sum_at_most", "effect": "deny", "applies_to": APPLIES,
                    "event": {"action": "mcp:pay/refund", "phase": "request"}, "sum": "/amount", "max": "500"},
    "exclusive": {"kind": "exclusive", "effect": "deny",
                  "sides": [EVENT, {"action": "mcp:crm/delete_order", "phase": "request"}]},
    "once_per": {"kind": "once_per", "effect": "deny", "applies_to": APPLIES, "per": EVENT},
    "consumes": {"kind": "consumes", "effect": "deny", "applies_to": APPLIES,
                 "outcome": {"dependency": "kyc", "id": "approved"},
                 "match": {"record": {"kind": "loan", "action_arg": "/loan_id"}}, "max_age_seconds": 300},
    "confines": {"kind": "confines", "effect": "deny", "applies_to": {"action": "*"},
                 "during": {"skill": "refund-*"}, "allow": ["mcp:crm/get_order"]},
}

#: A valid value of every optional member, by kind.
_COMMON_OPTIONAL = {"mode": "enforce", "message": "Refused.", "condition": "true",
                    "during": {"skill": "refund-check", "content_hash": "a" * 64}}
_CORRELATE = {"event_input": "/order_id", "action_arg": "/order_id"}
OPTIONAL: Dict[str, Dict[str, Any]] = {
    "requires": {**_COMMON_OPTIONAL, "correlate": _CORRELATE, "within": "PT1H",
                 "invalidated_by": {"action": "mcp:crm/cancel_order", "phase": "response"}},
    "forbids_after": {**_COMMON_OPTIONAL, "correlate": [_CORRELATE], "within": "PT30M"},
    "at_most": {**_COMMON_OPTIONAL, "correlate": _CORRELATE, "within": "PT10S"},
    "sum_at_most": {**_COMMON_OPTIONAL, "within": "PT24H"},
    "exclusive": {**_COMMON_OPTIONAL, "correlate": _CORRELATE},
    "once_per": {**_COMMON_OPTIONAL, "correlate": _CORRELATE, "within": "PT1M"},
    "consumes": {**_COMMON_OPTIONAL},
    "confines": {"mode": "enforce", "message": "Refused."},
}
#: A valid value of every member a matcher may carry.
MATCHER_MEMBERS = {"provenance": ["gateway_observed"], "where": {"fact": "verified", "eq": True},
                   "condition": "true", "fresh_until": {"fact": "checked_at"},
                   "max_age": {"from_fact": "checked_at", "seconds": 60}}


def _rule_spec(rule: Dict[str, Any]) -> Dict[str, Any]:
    """A run policy's spec with `rule` (in the admin API's names) as a file writes it."""
    return {"systemRef": {"name": "refund-agent"}, "rule": doc_case.to_file(rule)}


def _rule_ok(rule: Dict[str, Any]) -> bool:
    return _ok(lambda: rp.validate_rule({"id": "a-policy", **rule}, CTX))


def _rule_cases() -> List[Tuple[str, Dict[str, Any], str]]:
    """(id, a valid rule with the member, the member) for every member of every kind."""
    out = []
    for kind, base in BASE_RULES.items():
        out.append((f"{kind}.base", base, ""))
        for member, value in OPTIONAL[kind].items():
            out.append((f"{kind}.{member}", {**base, member: value}, member))
    for member, value in MATCHER_MEMBERS.items():
        out.append((f"event.{member}", {**BASE_RULES["requires"], "event": {**EVENT, member: value}}, f"event.{member}"))
    return out


@pytest.mark.parametrize("case", _rule_cases(), ids=[c[0] for c in _rule_cases()])
def test_each_rule_member_is_valid_and_misspelt_is_refused(case):
    _, rule, member = case
    agree("RunPolicy", _rule_spec(rule), _rule_ok(rule), True)
    names = list(rule) if not member else [member]
    for name in names:
        bad = copy.deepcopy(rule)
        holder, last = bad, name
        if "." in name:
            first, last = name.split(".")
            holder = bad[first]
        if last == "kind":
            continue
        holder[last + "x"] = holder.pop(last)
        problems = agree("RunPolicy", _rule_spec(bad), _rule_ok(bad), False)
        assert any(p.endswith(doc_case.camel(last) + "x") for p, _ in problems), (name, problems)


@pytest.mark.parametrize("rule", [
    {**BASE_RULES["requires"], "kind": "requirez"},
    {k: v for k, v in BASE_RULES["requires"].items() if k != "kind"},
    {**BASE_RULES["requires"], "effect": "block"},
    {**BASE_RULES["requires"], "mode": "shadow"},
    {**BASE_RULES["at_most"], "n": True},
    {**BASE_RULES["at_most"], "n": 0},
    {**BASE_RULES["at_most"], "n": "3"},
    {**BASE_RULES["requires"], "within": "PT"},
    {**BASE_RULES["requires"], "within": "1h"},
    {**BASE_RULES["requires"], "message": "a\u0007bell"},
    {**BASE_RULES["requires"], "event": {**EVENT, "phase": "later"}},
    {**BASE_RULES["requires"], "event": {**EVENT, "where": {"fact": "verified", "eq": True, "ne": False}}},
    {**BASE_RULES["requires"], "event": {**EVENT, "where": {"fact": "verified"}}},
    {**BASE_RULES["requires"], "event": {**EVENT, "where": {"fact": "verified", "glob_any": ["x"]}}},
    {**BASE_RULES["requires"], "event": {**EVENT, "pending_any": True}},
    {**BASE_RULES["requires"], "event": {**EVENT, "provenance": []}},
    {**BASE_RULES["requires"], "event": {**EVENT, "provenance": ["gateway_observed", "gateway_observed"]}},
    {**BASE_RULES["requires"], "correlate": {"event_input": "/a", "event_fact": "customer_id", "action_arg": "/a"}},
    {**BASE_RULES["requires"], "correlate": {"action_arg": "/a"}},
    {**BASE_RULES["requires"], "correlate": [_CORRELATE] * 4},
    {**BASE_RULES["exclusive"], "applies_to": APPLIES},
    {**BASE_RULES["exclusive"], "sides": [EVENT]},
    {**BASE_RULES["consumes"], "effect": "warn"},
    {**BASE_RULES["consumes"], "within": "PT1H"},
    {**BASE_RULES["confines"], "condition": "true"},
    {**BASE_RULES["confines"], "allow": []},
    {**BASE_RULES["confines"], "allow": ["mcp:crm/get_order", "mcp:crm/get_order"]},
    {k: v for k, v in BASE_RULES["confines"].items() if k != "during"},
    {**BASE_RULES["sum_at_most"], "max": True},
    {**BASE_RULES["sum_at_most"], "max": "1e3"},
    {**BASE_RULES["requires"], "during": {"skill": "Refund Check"}},
])
def test_a_rule_of_the_wrong_shape_is_refused_everywhere(rule):
    agree("RunPolicy", _rule_spec(rule), _rule_ok(rule), False)


def test_an_unknown_kind_is_refused_at_its_kind():
    problems = agree("RunPolicy", _rule_spec({**BASE_RULES["requires"], "kind": "requirez"}), None, False)
    assert [p for p, _ in problems] == ["rule.kind"], problems


def test_the_rule_models_have_the_grammars_members():
    assert set(rs.KIND_MODELS) == set(rp._KIND_MEMBERS)
    for kind, model in rs.KIND_MODELS.items():
        expected = set(rp._COMMON) - {"id"} | set(rp._KIND_MEMBERS[kind])
        if kind == "confines":
            expected -= {"condition"}
        if kind == "exclusive":
            expected -= {"applies_to"}
        assert set(rs.member_names(model)) == expected, kind
        required = {n for n, f in model.model_fields.items() if f.is_required()} - {"kind", "effect"}
        assert required == set(rp._REQUIRED[kind]) | ({"during"} if kind == "confines" else set()), kind
    assert set(rs.member_names(rs.Matcher)) == {"action", "phase", "provenance", "where", "condition",
                                                "fresh_until", "max_age"}
    assert set(rs.member_names(rs.Invalidation)) == set(rs.member_names(rs.Matcher)) | {"correlate"}
    assert set(rs.member_names(rs.FactCondition)) == {"fact", *rp._OPERATORS}


# ── limits: every section and key ────────────────────────────────────────


def _camel(doc: Any) -> Any:
    return doc_case.to_file(doc, frozenset({"per_tool"}))


def _keys(model: type) -> List[Tuple[str, type]]:
    """(section, its model) of a limits document."""
    out = []
    for name, f in model.model_fields.items():
        inner = [a for a in getattr(f.annotation, "__args__", ()) if isinstance(a, type)]
        out.append((name, inner[0]))
    return out


def _value(model: type, key: str) -> Any:
    if key == "hard_stop":
        return True
    if "percent" in key:
        return 80
    if "usd" in key or key in ("timeout_seconds", "max_payload_size_mb"):
        return 2.5
    return 5


def _limit_cases() -> List[Tuple[str, str, Dict[str, Any]]]:
    out = []
    for family, model in (("llm", ld.LlmLimitsDocument), ("skill", ld.SkillLimitsDocument),
                          ("mcp", McpLimitsDocument)):
        for section, section_model in _keys(model):
            if section == "per_tool":
                out.append((family, f"{section}.search", {section: {"search": {"max_calls_per_minute": 5}}}))
                continue
            for key in section_model.model_fields:
                if section_model.model_fields[key].annotation is type(None):
                    continue  # a key this release does not take
                out.append((family, f"{section}.{key}", {section: {key: _value(section_model, key)}}))
    return out


def _binding(family: str, limits: Dict[str, Any]) -> Dict[str, Any]:
    if family == "llm":
        return {"models": [{"modelRef": {"name": "gpt"}, "limits": limits}]}
    if family == "skill":
        return {"skills": [{"skillRef": {"name": "check"}, "limits": limits}]}
    return {"mcpServers": [{"serverRef": {"name": "crm"}, "limits": limits}]}


def _limits_ok(family: str, product: Dict[str, Any]) -> bool:
    if family == "mcp":
        return ResourceGroup.validate_mcp_limits_structure(product)[0]
    attr = {"llm": "llm_global_limits", "skill": "skill_global_limits"}[family]
    group = ResourceGroup(**{attr: product})
    return (group.validate_llm_limits() if family == "llm" else group.validate_skill_limits())[0]


@pytest.mark.parametrize("family, path, product", _limit_cases(), ids=[f"{c[0]}.{c[1]}" for c in _limit_cases()])
def test_each_limit_is_valid_and_misspelt_is_refused(family, path, product):
    for spec in (_binding(family, _camel(product)), {"limits": {family: _camel(product)}}):
        agree("ResourceGroup", spec, _limits_ok(family, product), True)
        agree("AISystem", spec, None, True)
    section, key = path.split(".")
    bad = copy.deepcopy(product)
    if section == "per_tool":
        bad[section][key]["max_calls_per_minutex"] = bad[section][key].pop("max_calls_per_minute")
    else:
        bad[section][key + "x"] = bad[section].pop(key)
    for spec in (_binding(family, _camel(bad)), {"limits": {family: _camel(bad)}}):
        problems = agree("ResourceGroup", spec, _limits_ok(family, bad), False)
        assert any(p.endswith(doc_case.camel(key) + "x") or p.endswith("maxCallsPerMinutex") for p, _ in problems), problems
    misspelt_section = {section + "x": product[section]}
    agree("ResourceGroup", _binding(family, _camel(misspelt_section)), _limits_ok(family, misspelt_section), False)


@pytest.mark.parametrize("family, product", [
    ("llm", {"budget": {"daily_limit_usd": -1}}),
    ("llm", {"budget": {"daily_limit_usd": "5"}}),
    ("llm", {"budget": {"hard_stop": False}}),
    ("llm", {"budget": {"daily_warning_percent": 101}}),
    ("llm", {"tokens": {"daily_limit": 1.5}}),
    ("llm", {"tokens": {"daily_limit": True}}),
    ("llm", {"concurrency": {"max_concurrent": -2}}),
    ("llm", {"throughput": {"max_requests_per_hour": -1}}),
    ("llm", {"throughput": {"max_requests_per_day": 2.5}}),
    ("llm", {"throughput": {"request_burst": "3"}}),
    ("llm", {"throughput": {"daily_warning_percent": 80}}),
    ("llm", {"frequency": {"max_calls_per_minute": 5}}),
    ("llm", {"frequency": {}}),
    ("skill", {"frequency": {"max_calls_per_minute": 5}}),
    ("skill", {"budget": {"daily_limit_usd": 1}}),
    ("skill", {"execution": {"daily_limit": -1}}),
    ("mcp", {"frequency": {"max_calls_per_minute": 0}}),
    ("mcp", {"execution": {"memory_limit_mb": 512}}),
    ("mcp", {"cost": {"daily_limit_usd": 1}}),
    ("mcp", {"per_tool": {"search": {"burst": 3}}}),
])
def test_limits_of_the_wrong_type_are_refused_everywhere(family, product):
    agree("ResourceGroup", _binding(family, _camel(product)), _limits_ok(family, product), False)


def test_what_a_schema_cannot_say_is_the_models_and_the_products():
    """A comparison between two members is not a JSON Schema's to make: the
    schema takes it, the model the plan parses with and the product refuse it."""
    for family, product in (("mcp", {"frequency": {"max_calls_per_minute": 10, "max_calls_per_hour": 5}}),
                            ("llm", {"throughput": {"max_requests_per_minute": 10, "max_requests_per_hour": 5}}),
                            ("llm", {"throughput": {"max_requests_per_hour": 10, "max_requests_per_day": 5}}),
                            ("llm", {"throughput": {"max_requests_per_minute": 10, "max_requests_per_day": 5}})):
        spec = _binding(family, _camel(product))
        assert schema_ok("ResourceGroup", spec)
        assert model_problems("ResourceGroup", spec) and not _limits_ok(family, product)


def test_a_limit_this_release_does_not_enforce_keeps_its_sentence():
    problems = model_problems("ResourceGroup", _binding("mcp", {"execution": {"memoryLimitMb": 512}}))
    assert problems == [("mcpServers.0.limits.execution.memoryLimitMb",
                         "MCP limit execution.memory_limit_mb is not available in this release: a gateway cannot "
                         "bound a remote server's memory; leave it unset.")]
    problems = model_problems("ResourceGroup", _binding("llm", {"budget": {"hardStop": False}}))
    assert problems[0][0] == "models.0.limits.budget.hardStop" and "not available in this release" in problems[0][1]


def test_the_mcp_models_have_the_keys_the_gateway_reads():
    assert set(McpFrequencyLimitsDocument.model_fields) == set(MCP_FREQUENCY_KEYS)
    assert set(McpExecutionLimitsDocument.model_fields) == set(MCP_LIMITS_KEYS["execution"])
    assert set(McpDataLimitsDocument.model_fields) == set(MCP_LIMITS_KEYS["data"])
    assert set(McpLimitsDocument.model_fields) == set(MCP_LIMITS_KEYS)


def test_the_admin_api_takes_an_llm_rate_limit_on_a_model_binding():
    from app.services import resource_groups as rg

    group = ResourceGroup(id="g", tenant_id="t", name="g")
    rg.check_item_limits(group, "model", {"throughput": {
        "max_requests_per_minute": 5, "max_requests_per_hour": 60, "max_requests_per_day": 100,
        "request_burst": 2, "cooldown_seconds": 30}})


def test_an_llm_limits_document_has_one_rate_shape():
    """`throughput` is the LLM rate shape: the per-minute rates with their
    bursts, the hourly and daily request windows and the cooldown. There is
    no `frequency` block (refused as unknown), and its keys are no
    throughput keys."""
    assert "frequency" not in ld.LlmLimitsDocument.model_fields
    assert not hasattr(ld, "LlmFrequencyLimits")
    assert {"max_requests_per_minute", "max_requests_per_hour", "max_requests_per_day", "request_burst",
            "cooldown_seconds"} <= set(ld.LlmThroughputLimits.model_fields)
    assert not {"max_calls_per_minute", "max_calls_per_hour", "max_calls_per_day",
                "burst_limit"} & set(ld.LlmThroughputLimits.model_fields)
    for doc in ({"frequency": {"max_calls_per_minute": 5}}, {"frequency": None},
                {"throughput": {"max_calls_per_hour": 5}}):
        with pytest.raises(ValidationError):
            ld.LlmLimitsDocument.model_validate(doc)


# ── the models against what the gateway reads ────────────────────────────


def _rust_block(source: str, signature: str, start: Optional[int] = None) -> str:
    """The text of the Rust item that starts at `signature` (its first
    occurrence, or the one at `start`), to its closing brace at the
    signature's indentation."""
    start = source.index(signature) if start is None else start
    line_start = source.rindex("\n", 0, start) + 1
    indent = source[line_start:start]
    end = source.index("\n" + indent + "}\n", start)
    return source[start:end]


def _read_keys(block: str) -> set:
    import re

    return set(re.findall(r'(?:get|geti|getf|pos_i)\((?:[a-z_]+, )?"([a-z_]+)"\)', block))


@pytest.fixture(scope="module")
def gateway_usage() -> Tuple[str, str]:
    core = core_repo_path()
    return ((core / "src/services/usage.rs").read_text(encoding="utf-8"),
            (core / "src/services/limits.rs").read_text(encoding="utf-8"))


def test_the_llm_models_have_the_keys_the_gateway_reads(gateway_usage):
    """Every section the gateway's LLM rate reader navigates is a member of
    the LLM limits document, and each section's model has exactly the keys
    the gateway's parser of that section reads: a key the model lacks is
    enforced but refused at save, one it has but the gateway does not read
    is stored and never enforced."""
    import re

    usage, limits = gateway_usage
    rate = _rust_block(usage, "pub async fn llm_rate_dims(")
    assert "FreqLimits" not in rate and "freq_dims" not in rate
    scope = _rust_block(usage, "fn llm_scope_rate_dims(")
    sections = set(re.findall(r'&\["([a-z_]+)"\]', scope))
    assert sections == {"throughput"}, sections
    assert "FreqLimits" not in scope and "freq_dims" not in scope
    assert sections <= set(ld.LlmLimitsDocument.model_fields)
    assert _read_keys(_rust_block(usage, "fn parse_llm_throughput(")) == set(ld.LlmThroughputLimits.model_fields)
    assert _read_keys(_rust_block(usage, "fn parse_llm_concurrency(")) == set(ld.LlmConcurrencyLimits.model_fields)
    # The MCP and A2A `frequency` blocks are the only readers of the call shape.
    for m in re.finditer(r"FreqLimits::at\(", usage):
        enclosing = re.findall(r"\bfn ([a-z_0-9]+)", usage[:m.start()])[-1]
        assert "llm" not in enclosing, enclosing


def test_the_skill_model_has_the_keys_the_gateway_reads(gateway_usage):
    """A skill's limits are its execution quotas: the gateway reads no rate
    limit (`frequency`) for a skill, so the skill document has none."""
    import re

    usage, limits = gateway_usage
    for m in re.finditer(r"FreqLimits::at\(", usage):
        enclosing = re.findall(r"\bfn ([a-z_0-9]+)", usage[:m.start()])[-1]
        assert "skill" not in enclosing, enclosing
    read = set()
    for m in re.finditer(r'if let Some\(exec\) = [a-z_]+\.get\("execution"\)', usage):
        read |= _read_keys(_rust_block(usage, m.group(0), m.start()).split("\n", 1)[1])
    assert {"daily_limit", "monthly_limit", "daily_warning_percent"} <= read
    assert read <= set(ld.SkillExecutionLimits.model_fields), read
    assert set(ld.SkillLimitsDocument.model_fields) == {"execution"}


def test_the_admin_api_refuses_a_bindings_unknown_limit():
    from fastapi import HTTPException

    from app.services import resource_groups as rg

    group = ResourceGroup(id="g", tenant_id="t", name="g")
    for family, limits in (("model", {"budget": {"daily_limt_usd": 1}}), ("skill", {"executions": {}}),
                           ("model", {"frequency": {"max_calls_per_minute": 5}}),
                           ("model", {"throughput": {"max_requests_per_minut": 5}}),
                           ("skill", {"frequency": {"max_calls_per_minute": 5}})):
        with pytest.raises(HTTPException) as e:
            rg.check_item_limits(group, family, limits)
        assert e.value.status_code == 400 and "Extra inputs are not permitted" in e.value.detail


# ── the published schemas and a plan ─────────────────────────────────────


@pytest.fixture(scope="module")
def h():
    from tests.test_config_kind_examples import _NoDiscovery, _encryption

    harness = build_admin_harness([create_config_router(BrutorLogger("t"), encryption_service=_encryption(),
                                                        mcp_server_manager=_NoDiscovery())])
    yield harness
    harness.close()


def test_the_server_publishes_each_blocks_schema_closed(h):
    r = h.client.get("/v1/admin/config/schema", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    kinds = r.json()["kinds"]
    system = kinds["AISystem"]["properties"]["spec"]
    assert system == {k: v for k, v in _schema("AISystem").items() if k != "$defs"} | {
        k: v for k, v in system.items() if k not in _schema("AISystem")}
    defs = kinds["AISystem"]["$defs"]
    assert system["properties"]["envelope"]["anyOf"][0]["additionalProperties"] is False
    assert system["properties"]["outcomes"]["anyOf"][0]["items"]["additionalProperties"] is False
    scope_schema = defs["DataScope"]["properties"]
    # A document's rule names an MCP tool by its server's name (`DocDataScopeRule`).
    assert all(defs[d]["additionalProperties"] is False for d in ("DataScopeKey", "DocDataScopeRule"))
    assert scope_schema["keys"]["items"] == {"$ref": "#/$defs/DataScopeKey"}
    rule = kinds["RunPolicy"]["properties"]["spec"]["properties"]["rule"]
    assert len(rule["oneOf"]) == len(rs.KIND_MODELS)
    assert all(m["additionalProperties"] is False for m in rule["oneOf"])
    model_limits = defs["ModelBinding"]["properties"]["limits"]["anyOf"][0]
    assert model_limits["additionalProperties"] is False
    assert set(model_limits["properties"]) == {"budget", "tokens", "requests", "throughput", "concurrency"}
    throughput = model_limits["properties"]["throughput"]["anyOf"][0]
    assert throughput["additionalProperties"] is False
    assert {"maxRequestsPerMinute", "maxRequestsPerHour", "maxRequestsPerDay"} <= set(throughput["properties"])
    assert "dailyLimitUsd" in model_limits["properties"]["budget"]["anyOf"][0]["properties"]


@pytest.mark.parametrize("kind, spec, path", [
    ("AISystem", {"envelope": {"max_cost_per_run_usdd": 2}}, "spec.envelope.max_cost_per_run_usdd"),
    ("AISystem", {"outcomes": [{**OUTCOME, "labell": "x"}]}, "spec.outcomes[0].labell"),
    ("AISystem", {"outcomes": [{**OUTCOME, "variants": [{"id": "a", "label": "A", "expect": {"maxActionz": 1}}]}]},
     "spec.outcomes[0].variants[0].expect.maxActionz"),
    ("AISystem", {"dataScope": {"rules": [{"tool": "t", "argument": "a", "key": "k", "keyy": "k"}]}},
     "spec.dataScope.rules[0].keyy"),
    ("AISystem", {"models": [{"modelRef": {"name": "gpt"}, "limits": {"budget": {"dailyLimitUsdd": 1}}}]},
     "spec.models[0].limits.budget.dailyLimitUsdd"),
    ("ResourceGroup", {"mcpServers": [{"serverRef": {"name": "crm"},
                                       "limits": {"perTool": {"search": {"burstLimitt": 2}}}}]},
     "spec.mcpServers[0].limits.perTool.search.burstLimitt"),
    ("ResourceGroup", {"limits": {"llm": {"tokens": {"dailyLimitt": 1}}}}, "spec.limits.llm.tokens.dailyLimitt"),
    ("RunPolicy", _rule_spec({**BASE_RULES["requires"], "event": {**EVENT, "where": {"fact": "v", "eq": 1, "x": 2}}}),
     "spec.rule.event.where.x"),
    ("RunPolicy", _rule_spec({**BASE_RULES["consumes"], "match": {"record": {"kind": "loan", "action_arg": "/a",
                                                                              "version_argg": "/v"}}}),
     "spec.rule.match.record.versionArgg"),
    ("RunPolicy", {**_rule_spec(BASE_RULES["consumes"]), "rule": {**_rule_spec(BASE_RULES["consumes"])["rule"],
                                                                  "max_age_seconds": 300}},
     "spec.rule.max_age_seconds"),
])
def test_a_plan_refuses_an_unknown_member_at_its_path(h, kind, spec, path):
    doc = {"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": "refund-agent"}, "spec": spec}
    r = h.client.post("/v1/admin/config/plan", json={"documents": [doc], "stack": "closed"},
                      headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    paths = [p["path"] for p in r.json()["detail"]["problems"]]
    assert path in paths, paths
