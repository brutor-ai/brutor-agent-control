# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run-policy conditions in the Control Plane: what a compile is sent, how the
core's answer is read, the limits across rules, widening, and the transport.

The core and the Control Plane read one fixture
(`tests/fixtures/run_policy_condition_cases.json` in the core, through
`tests/core_repo.py`):

* `widening_cases`: every cell of the widening table, through the
  comparator's rule and through `run_policy_widening.diff_policy` on real
  rules;
* `compile_cases`: each case's codes, as the core answers them, become
  problems (errors) and checks (warnings) exactly;
* `constants`: the limits across rules are the core's.

The transport fails closed: an unreachable core, a `5xx`, a body that is
not a compile, all mean no compile.

A missing fixture fails; it never skips.
"""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any, Dict

import httpx
import pytest

from app.services import run_policy_checks as checks
from app.services import run_policy_conditions as conditions
from app.services.assurance_checks import core_client
from app.services.run_policy_widening import diff_policy
from tests.core_repo import core_repo_path


@lru_cache(maxsize=1)
def fixture() -> Dict[str, Any]:
    path = core_repo_path() / "tests" / "fixtures" / "run_policy_condition_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the run-policy condition fixture is required")
    data = json.loads(path.read_text())
    assert data["schema"] == "brutor/run-policy-condition-cases/1"
    return data


@pytest.fixture(autouse=True)
def _fresh_cache():
    conditions.clear_cache()
    yield
    conditions.clear_cache()


# -- widening ------------------------------------------------------------------

#: A rule of each kind with the fixture's site holding the condition.
_SITES = {
    "rule": ("requires", "/condition", "enabling-free"),
    "requires.event": ("requires", "/event/condition", None),
    "invalidated_by": ("requires", "/invalidated_by/condition", None),
    "forbids_after.event": ("forbids_after", "/event/condition", None),
    "at_most.event": ("at_most", "/event/condition", None),
    "sum_at_most.event": ("sum_at_most", "/event/condition", None),
    "once_per_enabling": ("once_per", "/per/condition", None),
    "exclusive": ("exclusive", "/sides/0/condition", None),
}
_WIDENING_SITE = {"rule": "rule", "requires.event": "enabling", "once_per_enabling": "enabling"}


def _rule(kind: str) -> Dict[str, Any]:
    m = {"action": "mcp:risk/credit_limit", "phase": "response"}
    base: Dict[str, Any] = {"id": "r", "kind": kind, "effect": "deny", "mode": "enforce", "enabled": True,
                            "applies_to": {"action": "mcp:payments/transfer_funds"}}
    if kind == "requires":
        base.update(event=dict(m), invalidated_by=dict(m))
    elif kind in ("forbids_after", "at_most"):
        base.update(event=dict(m), **({"n": 3} if kind == "at_most" else {}))
    elif kind == "sum_at_most":
        base.update(event={"action": "mcp:payments/transfer_funds", "phase": "request"}, sum="/amount", max="1000")
    elif kind == "once_per":
        base.update(per=dict(m))
    elif kind == "exclusive":
        base.pop("applies_to")
        base.update(sides=[dict(m), {"action": "mcp:payments/transfer_funds", "phase": "request"}])
    return base


def _with(rule: Dict[str, Any], path: str, text: Any) -> Dict[str, Any]:
    out = json.loads(json.dumps(rule))
    holder: Any = out
    tokens = path.strip("/").split("/")
    for t in tokens[:-1]:
        holder = holder[int(t)] if isinstance(holder, list) else holder[t]
    if text is None:
        holder.pop(tokens[-1], None)
    else:
        holder[tokens[-1]] = text
    return out


@pytest.mark.parametrize("row", fixture()["widening_cases"], ids=lambda r: f"{r['site']}-{r['change']}")
def test_widening_case(row: Dict[str, Any]) -> None:
    site = _WIDENING_SITE.get(row["site"], "other")
    assert conditions.condition_change(site, row["before"], row["after"]) == row["expect"]
    if row["site"] not in _SITES:
        return  # the counted side of `once_per` has no authored matcher
    kind, path, _ = _SITES[row["site"]]
    before = _with(_rule(kind), path, row["before"])
    after = _with(_rule(kind), path, row["after"])
    widened, narrowed, _ = diff_policy(before, after)
    named = [c for c in widened + narrowed if "condition_" in c]
    assert len(named) == 1, named
    assert (named[0] in widened) == (row["expect"] == "widening")
    assert (named[0] in narrowed) == (row["expect"] == "tightening")


def test_an_unchanged_condition_is_no_change() -> None:
    rule = _with(_rule("requires"), "/condition", "action.args.amount > 1")
    assert diff_policy(rule, json.loads(json.dumps(rule))) == ([], [], [])


# -- what a compile is sent ----------------------------------------------------


EXTRACTORS = [{"action": "mcp:risk/credit_limit", "phase": "response", "facts": [
    {"name": "limit_eur", "path": "/structuredContent/limit_eur", "type": "number"},
    {"name": "customer_id", "path": "/structuredContent/customer_id", "type": "string", "sensitive": True}]}]
SCHEMA = {"type": "object", "properties": {"amount": {"type": "number"}, "iban": {"type": "string"}}}


def _cctx() -> conditions.CompileContext:
    return conditions.CompileContext(
        extractors=EXTRACTORS,
        sensitive_by_action={"mcp:payments/transfer_funds": ["/iban"], "mcp:risk/credit_limit": ["/ssn"]},
        schema_of=lambda a: SCHEMA if a == "mcp:payments/transfer_funds" else None,
    )


@pytest.mark.parametrize("kind,path,role,timing", [
    ("requires", "/event", "requires", "decision"),
    ("requires", "/invalidated_by", "invalidated_by", "decision"),
    ("forbids_after", "/event", "forbids_after", "decision"),
    ("at_most", "/event", "at_most", "charge"),
    ("sum_at_most", "/event", "sum_at_most", "charge"),
    ("once_per", "/per", "once_per_enabling", "decision"),
    ("exclusive", "/sides/1", "exclusive", "decision"),
])
def test_every_matcher_is_compiled_under_its_role_and_timing(kind, path, role, timing) -> None:
    rule = _with(_rule(kind), path + "/condition", "event.seq > 0")
    [site] = conditions.sites(rule)
    assert (site.path, site.role, site.timing) == (path + "/condition", role, timing)
    body = conditions.compile_request(rule, site, _cctx())
    assert body["profile"] == "run_policy_event" and body["matcher"] == {"role": role, "timing": timing}
    matcher = conditions._member(rule, path)
    assert body["facts"] == _cctx().facts(matcher["action"], matcher["phase"])
    if timing == "charge":
        # Judged with no pending step: nothing of a step is readable.
        assert body["arg_schema"] is None
        assert body["sensitive_args"] == sorted(_cctx().sensitive(matcher["action"]))


def test_a_rule_condition_reads_the_tools_schema_and_its_sensitive_pointers() -> None:
    rule = _with(_rule("requires"), "/condition", "has(action.args.amount)")
    [site] = conditions.sites(rule)
    body = conditions.compile_request(rule, site, _cctx())
    assert body == {"profile": "run_policy_rule", "expression": "has(action.args.amount)",
                    "applies_to_surface": "mcp", "matcher": None, "facts": None,
                    "sensitive_args": ["/iban"], "arg_schema": SCHEMA}


def test_an_event_condition_also_keeps_the_events_sensitive_inputs() -> None:
    rule = _with(_rule("requires"), "/event/condition", "event.facts.limit_eur > 1")
    [site] = conditions.sites(rule)
    body = conditions.compile_request(rule, site, _cctx())
    assert body["sensitive_args"] == ["/iban", "/ssn"]
    assert {"name": "customer_id", "type": "string", "sensitive": True} in body["facts"]


def test_a_glob_rule_has_no_schema_and_every_matching_actions_sensitive_pointers() -> None:
    rule = _with({**_rule("requires"), "applies_to": {"action": "mcp:payments/*"}}, "/condition", "true")
    [site] = conditions.sites(rule)
    body = conditions.compile_request(rule, site, _cctx())
    assert body["arg_schema"] is None and body["sensitive_args"] == ["/iban"]


def test_consumes_takes_the_rule_condition_only() -> None:
    assert [s.path for s in conditions.matcher_sites({"kind": "consumes"})] == []


@pytest.mark.parametrize("value,ok", [("x", True), ("  ", False), ("", False), (1, False), ("é" * 2048, True),
                                      ("é" * 2049, False), ("a" * 4096, True), ("a" * 4097, False)])
def test_the_text_of_a_condition(value, ok) -> None:
    assert conditions.text_ok(value) is ok


# -- the core's answer ---------------------------------------------------------


def _answer(case: Dict[str, Any]) -> Dict[str, Any]:
    exp = case["expect"]
    errors = [{"code": c, "message": f"{c} message"} for c in exp.get("errors", [])]
    warnings = [{"code": c, "message": f"{c} message", **({"reason": "always_false"} if c == "condition_constant"
                                                           and "false" in case["expression"] else {})}
                for c in exp.get("warnings", [])]
    refs = exp.get("references") or {"variables": [], "arg_paths": [], "event_input_paths": [], "event_facts": []}
    return {"ok": exp["ok"], "errors": errors, "warnings": warnings, "references": refs,
            "profile": case["profile"], "profile_version": 1, "cost": 5, "source_sha256": "0" * 64}


_RUN_POLICY_CASES = [c for c in fixture()["compile_cases"] if c["profile"] != "ledger" and "errors" in c["expect"]]


@pytest.mark.parametrize("case", _RUN_POLICY_CASES, ids=lambda c: c["name"])
def test_compile_codes_become_problems_and_checks(case: Dict[str, Any]) -> None:
    compiled = conditions.read_compile(_answer(case))
    path = "/condition" if case["profile"] == "run_policy_rule" else "/event/condition"
    assert [code for _, code, _ in conditions.problems_of({path: compiled})] == case["expect"]["errors"]
    draft = {"id": "r", "kind": "requires", "effect": "deny", "mode": "audit", "enabled": True,
             "definition": {"applies_to": {"action": "model:x"}, "event": {"action": "model:y", "phase": "request"}}}
    world = checks.World(closure={"agents": [{"id": "a", "default_deny": False, "grants": []}]})
    problems, found, save = checks.evaluate(world, [draft], draft, "proposed", {"r": {path: compiled}})
    assert [p["code"] for p in problems] == case["expect"]["errors"]
    assert all(p["field"] == path.lstrip("/").replace("/", ".") for p in problems)
    relayed = [c["code"] for c in found if c["code"].startswith("condition_")]
    assert relayed == case["expect"]["warnings"]
    assert save == ("run_policy_invalid" if case["expect"]["errors"] else "saved")


@pytest.mark.parametrize("bad", [
    {},
    {"ok": "yes", "errors": [], "warnings": [], "references": None, "profile_version": 1},
    {"ok": True, "errors": [], "warnings": [], "references": None, "profile_version": 1},
    {"ok": True, "errors": [{"message": "no code"}], "warnings": [], "references": {}, "profile_version": 1},
    {"ok": True, "errors": [], "warnings": [], "references": {"variables": "action"}, "profile_version": 1},
    {"ok": True, "errors": [], "warnings": [], "profile_version": "1",
     "references": {"variables": [], "arg_paths": [], "event_input_paths": [], "event_facts": []}},
    {"ok": False, "error": "profile must be run_policy_rule or run_policy_event"},
])
def test_an_answer_that_is_not_a_compile_is_no_compile(bad) -> None:
    with pytest.raises(conditions.ConditionEvaluatorUnavailable):
        conditions.read_compile(bad)


def test_a_compile_is_reused_for_the_same_request(monkeypatch) -> None:
    calls = []

    def compile_condition(tenant_id, body):
        calls.append(body)
        return _answer(_RUN_POLICY_CASES[0])

    monkeypatch.setattr(core_client, "compile_condition", compile_condition)
    body = {"profile": "run_policy_rule", "expression": "true"}
    conditions.compile_one("t1", body)
    conditions.compile_one("t1", dict(body))
    conditions.compile_one("t1", {**body, "expression": "false"})
    assert len(calls) == 2


def test_a_read_marks_an_uncompiled_condition_and_a_save_refuses(monkeypatch) -> None:
    def down(tenant_id, body):
        raise core_client.CoreUnavailable("down")

    monkeypatch.setattr(core_client, "compile_condition", down)
    rule = _with(_rule("requires"), "/condition", "true")
    assert conditions.compile_rule_or_mark("t1", rule, _cctx())["/condition"]["unavailable"] is True
    with pytest.raises(conditions.ConditionEvaluatorUnavailable):
        conditions.compile_rule("t1", rule, _cctx())


# -- limits across rules ---------------------------------------------------------


LIMITS = {k: fixture()["constants"][k] for k in ("max_event_condition_rules", "max_rule_condition_cost_per_system")}


def _event_conditioned(i: int) -> Dict[str, Any]:
    return _with({**_rule("forbids_after"), "id": f"r{i}"}, "/event/condition", "event.seq > 0")


def test_at_most_the_published_number_of_rules_carry_an_event_condition() -> None:
    n = LIMITS["max_event_condition_rules"]
    others = [(_event_conditioned(i), {}) for i in range(n - 1)]
    assert conditions.limit_problems(_event_conditioned(99), {}, others, LIMITS) == []
    others.append((_event_conditioned(n), {}))
    [(path, code, _)] = conditions.limit_problems(_event_conditioned(99), {}, others, LIMITS)
    assert (path, code) == ("/event/condition", "condition_rule_limit")
    # A rule without an event condition is not counted against it.
    assert conditions.limit_problems(_rule("forbids_after"), {}, others, LIMITS) == []


def test_the_rule_conditions_of_a_system_share_one_cost_budget() -> None:
    budget = LIMITS["max_rule_condition_cost_per_system"]
    others = [(_rule("requires"), {"/condition": {"cost": budget - 10}})]
    assert conditions.limit_problems(_rule("requires"), {"/condition": {"cost": 10}}, others, LIMITS) == []
    [(path, code, message)] = conditions.limit_problems(_rule("requires"), {"/condition": {"cost": 11}}, others,
                                                         LIMITS)
    assert (path, code) == ("/condition", "condition_cost_limit") and str(budget) in message


def test_the_schemas_limits_are_read_from_the_core() -> None:
    schema = {"profile_version": 1, "profiles": [{"name": "run_policy_rule"}], "functions": ["has"],
              "limits": dict(LIMITS)}
    assert conditions.read_schema(schema)["limits"] == LIMITS
    with pytest.raises(conditions.ConditionEvaluatorUnavailable):
        conditions.read_schema({**schema, "limits": {}})


# -- the transport ---------------------------------------------------------------


class _Resp:
    def __init__(self, status: int, body: Any):
        self.status_code = status
        self._body = body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("status", request=httpx.Request("POST", "http://core"),
                                        response=httpx.Response(self.status_code))


def _transport(monkeypatch, result):
    seen = []

    def request(service, method, url, **kwargs):
        seen.append((service, method, url, kwargs))
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(core_client, "first_party_request", request)
    return seen


def test_the_transport_takes_the_path(monkeypatch) -> None:
    seen = _transport(monkeypatch, _Resp(200, {"ok": True}))
    assert core_client.compile_condition("t1", {"profile": "run_policy_rule"}) == {"ok": True}
    assert core_client.condition_schema("t1") == {"ok": True}
    assert [(m, u.rsplit("/v1", 1)[1]) for _, m, u, _ in seen] == [
        ("POST", "/assurance/conditions/compile"), ("GET", "/assurance/conditions/schema")]
    assert seen[0][3]["headers"]["X-Tenant-ID"] == "t1"
    with pytest.raises(ValueError):
        core_client.request("t1", "GET", "/v1/admin/anything")


@pytest.mark.parametrize("result", [
    httpx.ConnectError("refused"),
    httpx.ReadTimeout("slow"),
    _Resp(500, {"error": "boom"}),
    _Resp(503, {}),
    _Resp(200, ValueError("not json")),
    _Resp(200, ["not", "an", "object"]),
], ids=["connect", "timeout", "500", "503", "not-json", "not-object"])
def test_the_transport_fails_closed(monkeypatch, result) -> None:
    _transport(monkeypatch, result)
    with pytest.raises(core_client.CoreUnavailable):
        core_client.compile_condition("t1", {})
    with pytest.raises(conditions.ConditionEvaluatorUnavailable):
        conditions.compile_one("t1", {"profile": "run_policy_rule", "expression": "true"})


def test_a_refused_request_is_no_compile(monkeypatch) -> None:
    _transport(monkeypatch, _Resp(422, {"ok": False, "error": "an event condition names its matcher"}))
    assert core_client.compile_condition("t1", {})["ok"] is False
    with pytest.raises(conditions.ConditionEvaluatorUnavailable):
        conditions.compile_one("t1", {"profile": "run_policy_event", "expression": "true"})


def test_the_check_routes_keep_their_transport(monkeypatch) -> None:
    seen = _transport(monkeypatch, _Resp(200, {"ok": True, "errors": []}))
    core_client.compile_expression("t1", "run.llm_calls > 3")
    seen2 = _transport(monkeypatch, _Resp(422, {"ok": False, "error": "unknown version"}))
    assert core_client.backtest("t1", "c1", 1, 7) == {"ok": False, "error": "unknown version"}
    assert seen[0][2].endswith("/v1/assurance/checks/compile") and seen2[0][2].endswith("/v1/assurance/checks/backtest")
